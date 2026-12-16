"""Human-in-the-loop case workflow with mandatory Compliance Officer approval.

State machine
    DRAFT --submit--> PENDING_REVIEW --approve--> APPROVED
                                     \\--reject---> REJECTED --edit--> DRAFT
Rules enforced here (not in the UI):
* Only a ``compliance_officer`` can approve or reject, and must give a note.
* Four-eyes: the approver cannot be the author, last editor, or submitter.
* Approval is bound to the SHA-256 of the exact narrative text. Any later change
  is detected on export and the export is refused.
* Editing is only possible in DRAFT or REJECTED. Editing resets approvals.
* Every state change is written to the hash-chained audit log in the same
  transaction. If the audit write fails, the change is rolled back.
* Nothing here files a report. Export produces an "approved draft, not filed" text.
"""

from __future__ import annotations

import hashlib
import sqlite3
import time
import uuid
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from app.guardrails.middleware import AuditLog

DRAFT, PENDING, APPROVED, REJECTED = "DRAFT", "PENDING_REVIEW", "APPROVED", "REJECTED"
OFFICER_ROLE = "compliance_officer"


class HITLError(Exception):
    pass


@dataclass(frozen=True)
class Actor:
    user_id: str
    roles: tuple[str, ...] = ()


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class CaseStore:
    def __init__(self, db_path: str | Path, audit: AuditLog) -> None:
        self.path = Path(db_path)
        self.audit = audit
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS sar_cases (
                     case_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, status TEXT NOT NULL,
                     narrative TEXT NOT NULL, source TEXT, provider TEXT, finding_ids TEXT,
                     author TEXT NOT NULL, last_editor TEXT NOT NULL, submitted_by TEXT,
                     approver TEXT, decision_note TEXT, approved_sha TEXT,
                     created_at TEXT NOT NULL, updated_at TEXT NOT NULL, decided_at TEXT)"""
            )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    # ---------------------------------------------------------------- internals
    def _get(self, conn: sqlite3.Connection, case_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM sar_cases WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            raise HITLError(f"unknown case {case_id}")
        return row

    def _audit(self, event: str, row: Any, actor: Actor, **extra: Any) -> None:
        try:
            self.audit.append({
                "event": event, "case_id": row["case_id"], "account_id": row["account_id"],
                "user_id": actor.user_id, "narrative_sha256": _sha(row["narrative"]), **extra,
            })
        except Exception as exc:  # noqa: BLE001 - no audit trail, no state change
            raise HITLError(f"audit log unavailable ({type(exc).__name__}); change not applied") from None

    def _transition(self, case_id: str, actor: Actor, event: str, update_sql: str,
                    params: Sequence[Any], guard) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            with conn:  # commit on success, rollback on any error (including audit failure)
                before = self._get(conn, case_id)
                guard(before)
                conn.execute(update_sql, (*params, _now(), case_id))
                after = self._get(conn, case_id)
                self._audit(event, after, actor, status=after["status"])
                return dict(after)

    # ---------------------------------------------------------------- queries
    def get(self, case_id: str) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            return dict(self._get(conn, case_id))

    def list_cases(self, status: str | None = None, account_id: str | None = None) -> list[dict[str, Any]]:
        sql, args = "SELECT * FROM sar_cases WHERE 1=1", []
        if status:
            sql += " AND status = ?"
            args.append(status)
        if account_id:
            sql += " AND account_id = ?"
            args.append(account_id)
        with closing(self._connect()) as conn:
            return [dict(r) for r in conn.execute(sql + " ORDER BY created_at DESC, case_id", args)]

    # ---------------------------------------------------------------- workflow
    def create_draft(self, account_id: str, narrative: str, author: Actor, *, source: str,
                     provider: str | None = None, finding_ids: Sequence[str] = ()) -> str:
        if not narrative.strip():
            raise HITLError("narrative is empty")
        case_id = "CASE-" + uuid.uuid4().hex[:8].upper()
        now = _now()
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """INSERT INTO sar_cases (case_id, account_id, status, narrative, source, provider, finding_ids,
                                              author, last_editor, created_at, updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (case_id, account_id, DRAFT, narrative, source, provider, ",".join(finding_ids),
                     author.user_id, author.user_id, now, now),
                )
                self._audit("case_created", self._get(conn, case_id), author, status=DRAFT, source=source, provider=provider)
        return case_id

    def update_narrative(self, case_id: str, narrative: str, editor: Actor) -> dict[str, Any]:
        if not narrative.strip():
            raise HITLError("narrative is empty")

        def guard(row: sqlite3.Row) -> None:
            if row["status"] not in (DRAFT, REJECTED):
                raise HITLError(f"cannot edit a case in status {row['status']}")

        return self._transition(
            case_id, editor, "case_edited",
            "UPDATE sar_cases SET narrative = ?, status = 'DRAFT', last_editor = ?, submitted_by = NULL, "
            "approver = NULL, decision_note = NULL, approved_sha = NULL, decided_at = NULL, updated_at = ? "
            "WHERE case_id = ?",
            (narrative, editor.user_id), guard,
        )

    def submit(self, case_id: str, actor: Actor, issues: Sequence[str]) -> dict[str, Any]:
        if issues:
            raise HITLError("fix validation issues before submitting: " + "; ".join(issues[:3]))

        def guard(row: sqlite3.Row) -> None:
            if row["status"] != DRAFT:
                raise HITLError(f"only DRAFT cases can be submitted (status is {row['status']})")

        return self._transition(
            case_id, actor, "case_submitted",
            "UPDATE sar_cases SET status = 'PENDING_REVIEW', submitted_by = ?, updated_at = ? WHERE case_id = ?",
            (actor.user_id,), guard,
        )

    def _officer_guard(self, officer: Actor, note: str):
        def guard(row: sqlite3.Row) -> None:
            if OFFICER_ROLE not in officer.roles:
                raise HITLError("only a Compliance Officer can decide on a case")
            if row["status"] != PENDING:
                raise HITLError(f"case is not pending review (status is {row['status']})")
            if officer.user_id in {row["author"], row["last_editor"], row["submitted_by"]}:
                raise HITLError("four-eyes rule: approver must differ from author, editor and submitter")
            if not note.strip():
                raise HITLError("a decision note is required")
        return guard

    def approve(self, case_id: str, officer: Actor, note: str) -> dict[str, Any]:
        def guard(row: sqlite3.Row) -> None:
            self._officer_guard(officer, note)(row)

        with closing(self._connect()) as conn:
            sha = _sha(self._get(conn, case_id)["narrative"])
        return self._transition(
            case_id, officer, "case_approved",
            "UPDATE sar_cases SET status = 'APPROVED', approver = ?, decision_note = ?, approved_sha = ?, "
            "decided_at = datetime('now'), updated_at = ? WHERE case_id = ?",
            (officer.user_id, note.strip(), sha), guard,
        )

    def reject(self, case_id: str, officer: Actor, note: str) -> dict[str, Any]:
        return self._transition(
            case_id, officer, "case_rejected",
            "UPDATE sar_cases SET status = 'REJECTED', approver = ?, decision_note = ?, "
            "decided_at = datetime('now'), updated_at = ? WHERE case_id = ?",
            (officer.user_id, note.strip()), self._officer_guard(officer, note),
        )

    def export_approved(self, case_id: str, actor: Actor) -> str:
        """Release the approved text. Refuses if not approved or if the text changed after approval."""
        with closing(self._connect()) as conn:
            row = self._get(conn, case_id)
        if row["status"] != APPROVED:
            raise HITLError("export refused: case is not approved by a Compliance Officer")
        if _sha(row["narrative"]) != row["approved_sha"]:
            raise HITLError("export refused: narrative changed after approval")
        with closing(self._connect()) as conn, conn:
            self._audit("case_exported", self._get(conn, case_id), actor, status=APPROVED)
        header = (
            f"APPROVED DRAFT (NOT FILED). Case {row['case_id']}, account {row['account_id']}.\n"
            f"Approved by {row['approver']} on {row['decided_at']}. Note: {row['decision_note']}\n"
            "Filing with the regulator is a separate manual step.\n" + "-" * 60 + "\n"
        )
        return header + row["narrative"]
