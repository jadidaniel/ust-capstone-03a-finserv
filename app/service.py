"""Application service: wires analytics, guardrails, the LLM router, and HITL.

DEMO IDENTITY: ``DEMO_USERS`` stands in for real SSO. Replace it with your
identity provider before any real use. OBO tokens are issued locally with
``OBO_SIGNING_SECRET``; if that variable is unset a random per-process secret is
used (tokens die on restart) and ``ephemeral_secret`` is True.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from app.agents.narrative import (
    build_prompt, evidence_text, template_narrative, validate_narrative,
)
from app.analytics import AMLAnalyzer
from app.biometrics import BiometricError, FaceScreener
from app.watchlist_search import WatchlistError, WatchlistScreener
from app.guardrails.middleware import (
    AuditLog, ControlResult, OIDCVerifier, Document, GuardrailConfig, GuardrailMiddleware,
    GuardrailRequest, RelationshipStore, UserContext, issue_obo_token, verify_audit_chain,
)
from app.hitl import Actor, CaseStore, HITLError
from app.llm_router import get_breaker

ROOT = Path(__file__).resolve().parents[1]
TENANT = "finserv-demo"

DEMO_USERS: dict[str, dict[str, Any]] = {
    "analyst1": {"name": "Analyst One", "roles": ("analyst",), "accounts": "*"},
    "analyst2": {"name": "Analyst Two (limited)", "roles": ("analyst",), "accounts": ["ACC-1001", "ACC-4478"]},
    "officer1": {"name": "Compliance Officer One", "roles": ("compliance_officer",), "accounts": "*"},
    "officer2": {"name": "Compliance Officer Two", "roles": ("compliance_officer",), "accounts": "*"},
}


@dataclass
class DraftOutcome:
    ok: bool
    message: str
    case_id: str | None = None
    narrative: str = ""
    issues: list[str] = field(default_factory=list)
    provider: str | None = None
    blocked_by: str | None = None
    guard_results: list[ControlResult] = field(default_factory=list)


class InvestigationService:
    def __init__(
        self,
        *,
        transactions_csv: str | Path | None = None,
        sanctions_csv: str | Path | None = None,
        audit_path: str | Path | None = None,
        db_path: str | Path | None = None,
        llm_call: Callable[..., Any] | None = None,
        obo_secret: str | None = None,
    ) -> None:
        self.face_screener = None
        self.face_error: str | None = None
        face_root = Path(os.environ.get("FACE_ROOT") or ROOT / "data" / "faces")
        face_inv = Path(os.environ.get("FACE_INVENTORY_CSV") or ROOT / "data" / "face_inventory.csv")
        face_probes = Path(os.environ.get("FACE_PROBES_CSV") or face_root / "probes.csv")
        if os.environ.get("FACE_SCREENING", "on").lower() != "off" and face_inv.exists() and face_probes.exists():
            try:
                self.face_screener = FaceScreener(face_inv, face_probes, face_root)
            except BiometricError as exc:  # misconfigured inventory: run without face screening, say why
                self.face_error = str(exc)
        self.watchlist = None
        self.watchlist_error: str | None = None
        wl_csv = Path(os.environ.get("WATCHLIST_CSV") or ROOT / "data" / "regulatory_watchlist.csv")
        kyc_csv = Path(os.environ.get("KYC_CSV") or ROOT / "data" / "customer_kyc.csv")
        if os.environ.get("WATCHLIST_SCREENING", "on").lower() != "off" and wl_csv.exists() and kyc_csv.exists():
            try:
                self.watchlist = WatchlistScreener(wl_csv, kyc_csv)
            except WatchlistError as exc:  # misconfigured data: run without watchlist screening, say why
                self.watchlist_error = str(exc)
        self.analyzer = AMLAnalyzer(
            transactions_csv or ROOT / "data" / "aml_transactions.csv",
            sanctions_csv or ROOT / "data" / "sanctions_list.csv",
            face_screener=self.face_screener,
            watchlist_screener=self.watchlist,
        )
        env_secret = os.environ.get("OBO_SIGNING_SECRET", "")
        self.ephemeral_secret = not (obo_secret or env_secret)
        self._secret = obo_secret or env_secret or secrets.token_hex(32)

        self.audit_path = Path(audit_path or os.environ.get("AUDIT_LOG_PATH") or ROOT / "logs" / "audit.jsonl")
        self.audit = AuditLog(self.audit_path)  # one shared instance keeps the hash chain consistent
        self.relationships = RelationshipStore()
        for uid, u in DEMO_USERS.items():
            for acct in (self.analyzer.accounts() if u["accounts"] == "*" else u["accounts"]):
                self.relationships.add(f"user:{uid}", "viewer", f"doc:case-{acct}")

        self.config = GuardrailConfig(
            obo_secret=self._secret, audit_log_path=str(self.audit_path), max_output_tokens=1500,
        )
        self.breaker = get_breaker()
        self.oidc = OIDCVerifier(issuer="https://idp.demo.local", audience=self.config.obo_audience, secret=self._secret)
        self.guard = GuardrailMiddleware(self.config, relationships=self.relationships, audit=self.audit,
                                         oidc=self.oidc, circuit_breaker=self.breaker)
        self.cases = CaseStore(db_path or ROOT / "data" / "app.db", self.audit)
        self.llm_call = llm_call  # None means app.llm_router.generate (Claude, then Ollama)

    # ------------------------------------------------------------------ identity
    @staticmethod
    def actor(user_id: str) -> Actor:
        return Actor(user_id, tuple(DEMO_USERS[user_id]["roles"]))

    def _user_ctx(self, user_id: str) -> UserContext:
        token = issue_obo_token(self._secret, subject=user_id, tenant_id=TENANT, scopes=["llm:invoke"],
                                audience=self.config.obo_audience, ttl_seconds=300)
        vkey = self.guard.virtual_keys.issue(user_id=user_id, tenant_id=TENANT, ttl_s=300)
        return UserContext(user_id, TENANT, tuple(DEMO_USERS[user_id]["roles"]), token, vkey,
                           self.oidc.issue_demo_token(user_id, ttl_s=300))

    def can_view(self, user_id: str, account_id: str) -> bool:
        return self.relationships.check(user_id, "viewer", f"case-{account_id}")

    # ------------------------------------------------------------------ analytics
    def findings(self):
        return self.analyzer.all_findings()

    def account_risk(self):
        return self.analyzer.account_risk()

    def overview(self):
        return self.analyzer.overview()

    def case_file(self, account_id: str):
        return self.analyzer.build_case(account_id)

    def watchlist_review(self, user_id: str, account_id: str) -> list[dict[str, Any]]:
        """Possible watchlist matches for the reviewing person. Needs access to the account."""
        if not self.can_view(user_id, account_id) or not self.watchlist:
            return []
        return [{"hit": h, "entry_label": self.watchlist.entry_label(h["entry_id"])}
                for h in self.case_file(account_id).watchlist_hits]

    def face_review(self, user_id: str, account_id: str) -> list[dict[str, Any]]:
        """Possible face matches with both images, for the reviewing person. Needs access to the account."""
        if not self.can_view(user_id, account_id) or not self.face_screener:
            return []
        out = []
        for m in self.case_file(account_id).face_matches:
            out.append({
                "match": m,
                "entry_label": self.face_screener.entry_label(m["entry_id"]),
                "probe_svg": self.face_screener.image_for_review("probe", m["probe_id"]),
                "entry_svg": self.face_screener.image_for_review("entry", m["entry_id"]),
            })
        return out

    # ------------------------------------------------------------------ drafting
    def validate(self, narrative: str, account_id: str) -> list[str]:
        case = self.case_file(account_id)
        return validate_narrative(narrative, case.txn_ids, require_biometric_caveat=bool(case.face_matches or case.watchlist_hits))

    def draft(self, user_id: str, account_id: str, mode: str = "template") -> DraftOutcome:
        """mode: 'template' (no LLM) or 'llm' (through the guardrail middleware and LLM router)."""
        case = self.case_file(account_id)
        if not case.findings:
            return DraftOutcome(False, "No alerts for this account, nothing to draft.")
        actor = self.actor(user_id)

        if mode == "template":
            if not self.can_view(user_id, account_id):
                return DraftOutcome(False, "Access denied: you are not assigned to this account.", blocked_by="C09")
            text, provider, guard_results = template_narrative(case), "template", []
        else:
            doc = Document(f"case-{account_id}", TENANT, evidence_text(case))
            text, provider, guard_results = "", None, []
            issues: list[str] = []
            for attempt in range(2):  # one automatic repair pass
                req = GuardrailRequest(
                    user=self._user_ctx(user_id), prompt=build_prompt(case, issues or None),
                    documents=[doc], action="draft_sar",
                )
                resp = self.guard.run(req, self.llm_call, max_tokens=self.config.max_output_tokens)
                guard_results = resp.results
                if resp.status != "ok":
                    msg = {
                        "blocked": f"Blocked by guardrail {resp.blocked_by}.",
                        "error": "No language model is reachable (Claude and Ollama both failed). "
                                 "Use template mode, or check your API key, proxy URL, or local Ollama.",
                    }.get(resp.status, f"Request not completed ({resp.status}).")
                    return DraftOutcome(False, msg, blocked_by=resp.blocked_by, guard_results=guard_results)
                text, provider = resp.text, resp.provider
                issues = validate_narrative(text, case.txn_ids, require_biometric_caveat=bool(case.face_matches or case.watchlist_hits))
                if not issues:
                    break

        issues = validate_narrative(text, case.txn_ids, require_biometric_caveat=bool(case.face_matches or case.watchlist_hits))
        case_id = self.cases.create_draft(
            account_id, text, actor, source=mode, provider=provider,
            finding_ids=[f.finding_id for f in case.findings],
        )
        note = "Draft saved." if not issues else "Draft saved with validation issues. Fix them before submitting."
        return DraftOutcome(True, note, case_id, text, issues, provider, None, guard_results)

    # ------------------------------------------------------------------ workflow
    def edit(self, user_id: str, case_id: str, narrative: str) -> dict[str, Any]:
        self._require_access(user_id, case_id)
        return self.cases.update_narrative(case_id, narrative, self.actor(user_id))

    def submit(self, user_id: str, case_id: str) -> dict[str, Any]:
        row = self._require_access(user_id, case_id)
        issues = self.validate(row["narrative"], row["account_id"])
        return self.cases.submit(case_id, self.actor(user_id), issues)

    def approve(self, user_id: str, case_id: str, note: str) -> dict[str, Any]:
        row = self._require_access(user_id, case_id)
        issues = self.validate(row["narrative"], row["account_id"])  # re-check at approval time
        if issues:
            raise HITLError("narrative no longer passes validation: " + "; ".join(issues[:3]))
        return self.cases.approve(case_id, self.actor(user_id), note)

    def reject(self, user_id: str, case_id: str, note: str) -> dict[str, Any]:
        self._require_access(user_id, case_id)
        return self.cases.reject(case_id, self.actor(user_id), note)

    def export(self, user_id: str, case_id: str) -> str:
        self._require_access(user_id, case_id)
        return self.cases.export_approved(case_id, self.actor(user_id))

    def _require_access(self, user_id: str, case_id: str) -> dict[str, Any]:
        row = self.cases.get(case_id)
        if not self.can_view(user_id, row["account_id"]):
            raise HITLError("access denied: you are not assigned to this account")
        return row

    # ------------------------------------------------------------------ audit
    def audit_ok(self) -> bool:
        return (not self.audit_path.exists()) or verify_audit_chain(self.audit_path)

    def audit_tail(self, n: int = 15) -> list[str]:
        if not self.audit_path.exists():
            return []
        return self.audit_path.read_text(encoding="utf-8").splitlines()[-n:]
