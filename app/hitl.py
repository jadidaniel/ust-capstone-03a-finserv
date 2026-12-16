"""SAR case store and the mandatory Compliance Officer approval step.

Lifecycle::

    draft passes citation checks  -> PENDING_APPROVAL
    draft fails citation checks   -> NEEDS_REVISION   (cannot be approved)
    PENDING_APPROVAL -- approve --> APPROVED          (ready for the officer to file)
    PENDING_APPROVAL -- reject  --> REJECTED

Rules enforced here (the system never files a SAR itself):
* only a principal the policy allows to ``approve_sar`` / ``reject_sar`` may decide,
* the decider must not be the person who drafted it (four eyes),
* a written decision comment is required,
* only a PENDING_APPROVAL case can be decided, and only once.

Every state change is written to ``sar_events``; events carry IDs and
outcomes, never narrative text.
"""

from __future__ import annotations

import json
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import duckdb

from app.agents.sar_drafter import SARDraft
from app.guardrails.middleware import GuardrailMiddleware, Principal, ToolCall

PENDING = "PENDING_APPROVAL"
NEEDS_REVISION = "NEEDS_REVISION"
APPROVED = "APPROVED"
REJECTED = "REJECTED"
MIN_COMMENT_CHARS = 10

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sar_cases (
    sar_id            VARCHAR PRIMARY KEY,
    account_id        VARCHAR NOT NULL,
    status            VARCHAR NOT NULL,
    risk              VARCHAR,
    narrative         VARCHAR NOT NULL,
    provider          VARCHAR,
    model             VARCHAR,
    fallback_reason   VARCHAR,
    groundedness      DOUBLE,
    citation_check    VARCHAR,
    evidence_ids      VARCHAR,
    flagged_ids       VARCHAR,
    drafted_by        VARCHAR NOT NULL,
    drafted_at        TIMESTAMP NOT NULL,
    decided_by        VARCHAR,
    decided_at        TIMESTAMP,
    decision_comment  VARCHAR,
    audit_id          VARCHAR
);
CREATE TABLE IF NOT EXISTS sar_events (
    event_id  VARCHAR PRIMARY KEY,
    sar_id    VARCHAR NOT NULL,
    ts        TIMESTAMP NOT NULL,
    actor     VARCHAR NOT NULL,
    action    VARCHAR NOT NULL,
    detail    VARCHAR
);
"""


class ApprovalError(Exception):
    """The approval request breaks a HITL rule."""


@dataclass
class SARCase:
    sar_id: str
    account_id: str
    status: str
    risk: str | None
    narrative: str
    provider: str | None
    model: str | None
    fallback_reason: str | None
    groundedness: float | None
    citation_check: dict[str, Any]
    evidence_ids: list[str]
    flagged_ids: list[str]
    drafted_by: str
    drafted_at: str
    decided_by: str | None
    decided_at: str | None
    decision_comment: str | None
    audit_id: str | None

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class SARStore:
    def __init__(self, path: str | Path, middleware: GuardrailMiddleware) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.middleware = middleware
        self._lock = threading.Lock()
        self._memory = duckdb.connect(":memory:") if self.path == ":memory:" else None
        with self._connect() as con:
            con.execute(_SCHEMA)

    def _connect(self):
        if self._memory is not None:
            return _Borrowed(self._memory)
        return duckdb.connect(self.path)

    # ------------------------------------------------------------ writes

    def save_draft(self, draft: SARDraft, risk: str, drafted_by: Principal) -> SARCase:
        sar_id = f"SAR-{uuid.uuid4().hex[:10].upper()}"
        status = PENDING if draft.check.passed else NEEDS_REVISION
        with self._lock, self._connect() as con:
            con.execute(
                """
                INSERT INTO sar_cases (sar_id, account_id, status, risk, narrative, provider,
                    model, fallback_reason, groundedness, citation_check, evidence_ids,
                    flagged_ids, drafted_by, drafted_at, audit_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    sar_id,
                    draft.account_id,
                    status,
                    risk,
                    draft.narrative,
                    draft.provider,
                    draft.model,
                    draft.fallback_reason,
                    draft.groundedness,
                    json.dumps(draft.check.to_dict()),
                    json.dumps(draft.evidence_ids),
                    json.dumps(draft.flagged_ids),
                    drafted_by.user_id,
                    _now(),
                    draft.audit_id,
                ],
            )
            self._event(con, sar_id, drafted_by.user_id, "drafted", f"status={status}; provider={draft.provider}")
        return self.get(sar_id)

    def approve(self, sar_id: str, officer: Principal, comment: str) -> SARCase:
        return self._decide(sar_id, officer, comment, "approve_sar", APPROVED)

    def reject(self, sar_id: str, officer: Principal, comment: str) -> SARCase:
        return self._decide(sar_id, officer, comment, "reject_sar", REJECTED)

    def _decide(self, sar_id: str, officer: Principal, comment: str, action: str, status: str) -> SARCase:
        policy = self.middleware.evaluate_policy(officer, ToolCall(action, resource=f"sar:{sar_id}"))
        comment = (comment or "").strip()
        with self._lock, self._connect() as con:
            row = con.execute(
                "SELECT status, drafted_by FROM sar_cases WHERE sar_id = ?", [sar_id]
            ).fetchone()
            if row is None:
                raise KeyError(sar_id)
            current, drafted_by = row

            def deny(reason: str) -> ApprovalError:
                self._event(con, sar_id, officer.user_id, f"{action}_denied", reason)
                return ApprovalError(reason)

            if not policy.passed:
                raise deny("only a Compliance Officer can approve or reject a SAR")
            if officer.user_id == drafted_by:
                raise deny("the person who drafted a SAR cannot approve or reject it")
            if current != PENDING:
                raise deny(f"SAR is {current}; only {PENDING} can be decided")
            if len(comment) < MIN_COMMENT_CHARS:
                raise deny(f"a decision comment of at least {MIN_COMMENT_CHARS} characters is required")

            con.execute(
                """
                UPDATE sar_cases SET status = ?, decided_by = ?, decided_at = ?, decision_comment = ?
                WHERE sar_id = ? AND status = ?
                """,
                [status, officer.user_id, _now(), comment, sar_id, PENDING],
            )
            self._event(con, sar_id, officer.user_id, action, f"status={status}")
        return self.get(sar_id)

    @staticmethod
    def _event(con, sar_id: str, actor: str, action: str, detail: str) -> None:
        con.execute(
            "INSERT INTO sar_events VALUES (?, ?, ?, ?, ?, ?)",
            [uuid.uuid4().hex, sar_id, _now(), actor, action, detail],
        )

    # ------------------------------------------------------------ reads

    def get(self, sar_id: str) -> SARCase:
        cases = self._select("WHERE sar_id = ?", [sar_id])
        if not cases:
            raise KeyError(sar_id)
        return cases[0]

    def list(self, status: str | None = None, account_id: str | None = None) -> list[SARCase]:
        clauses, params = [], []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        return self._select(where + " ORDER BY drafted_at DESC", params)

    def events(self, sar_id: str) -> list[dict[str, Any]]:
        with self._connect() as con:
            cur = con.execute(
                "SELECT ts, actor, action, detail FROM sar_events WHERE sar_id = ? ORDER BY ts",
                [sar_id],
            )
            cols = [d[0] for d in cur.description]
            return [
                {**dict(zip(cols, r)), "ts": r[0].strftime("%Y-%m-%d %H:%M:%S")}
                for r in cur.fetchall()
            ]

    def _select(self, tail: str, params: list[Any]) -> list[SARCase]:
        with self._connect() as con:
            cur = con.execute(f"SELECT * FROM sar_cases {tail}", params)
            cols = [d[0] for d in cur.description]
            rows = [dict(zip(cols, r)) for r in cur.fetchall()]
        out = []
        for r in rows:
            for key in ("citation_check", "evidence_ids", "flagged_ids"):
                r[key] = json.loads(r[key]) if r[key] else ({} if key == "citation_check" else [])
            for key in ("drafted_at", "decided_at"):
                r[key] = r[key].strftime("%Y-%m-%d %H:%M:%S") if r[key] else None
            out.append(SARCase(**r))
        return out


class _Borrowed:
    """Context manager that lends a shared in-memory connection without closing it."""

    def __init__(self, con: duckdb.DuckDBPyConnection) -> None:
        self.con = con

    def __enter__(self) -> duckdb.DuckDBPyConnection:
        return self.con

    def __exit__(self, *exc: object) -> None:
        return None
