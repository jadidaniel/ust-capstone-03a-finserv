"""Investigation service: orchestrates gateway -> policy -> ReBAC -> input rails -> agents -> output rails -> audit."""
from __future__ import annotations

import time
import uuid

from . import audit, config
from .agents.pipeline import run_pipeline
from .agents.kyc_screen import KYCScreener
from .agents.sanctions_screen import SanctionsScreener
from .agents.sar_drafter import allowed_sets
from .guardrails import middleware, policy
from .guardrails.auth import Principal, require_account_access
from .guardrails.errors import PolicyDenied
from .guardrails.gateway import Gateway
from .guardrails.output_rails import new_canary
from .guardrails.rag_memory import AgentMemory
from .ledger import Ledger
from .schemas import DecisionRequest, FreezeRequest, InvestigateRequest, SARDraft


class InvestigationService:
    def __init__(self, ledger: Ledger | None = None, screener: SanctionsScreener | None = None,
                 kyc: KYCScreener | None = None, gateway: Gateway | None = None, memory: AgentMemory | None = None) -> None:
        self.ledger = ledger or Ledger()
        self.screener = screener or SanctionsScreener()
        self.kyc = kyc or KYCScreener(self.screener)
        self.gateway = gateway or Gateway()
        self.memory = memory or AgentMemory()
        self.drafts: dict[str, SARDraft] = {}
        self.freezes: dict[str, dict] = {}
        gl = config.DATA_DIR / "aml_rules" / "sar_guidelines.md"
        self.guidelines = gl.read_text(encoding="utf-8") if gl.exists() else ""

    def _authorize(self, principal: Principal, tool: str, **kw) -> None:
        d = policy.evaluate(tool, principal.role, **kw)
        if not d.allow:
            audit.security_event("policy.deny", "medium", tool=tool, sub=principal.sub, reason=d.reason)
            raise PolicyDenied(d.reason, d.requires_hitl)

    # ------------------------------------------------------------------------------------------
    def investigate(self, principal: Principal, req: InvestigateRequest) -> SARDraft:
        t0 = time.monotonic()
        self.gateway.check_rate(principal.sub)
        self.gateway.check_budget(principal.sub)
        self._authorize(principal, "ledger.read", days=req.days)
        self._authorize(principal, "sar.draft")
        self._authorize(principal, "kyc.screen")
        require_account_access(principal, req.account_id)  # ReBAC (9) / OBO (12)

        guarded = middleware.check_input(req.investigator_notes, principal.sub)
        canary = new_canary()
        ctx = {"ledger": self.ledger, "screener": self.screener, "kyc_screener": self.kyc, "principal": principal, "vault": guarded.vault,
               "notes": guarded.notes, "canary": canary, "guidelines": self.guidelines}
        with audit.span("investigation", account_id=req.account_id, obo_sub=principal.sub, days=req.days):
            state = run_pipeline(ctx, req.account_id, req.days)
        analysis, drafted = state["analysis"], state["drafted"]
        flagged = [s for s in state["sanctions"] if s.decision != "CLEAR"]
        ids, amounts, dates = allowed_sets(analysis["anomalies"])

        raw = {
            "draft_id": f"SAR-{uuid.uuid4().hex[:8].upper()}", "account_id": req.account_id,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "risk_score": analysis["risk_score"], "anomalies": [a.model_dump() for a in analysis["anomalies"]],
            "sanctions": [s.model_dump() for s in flagged],
            "kyc": analysis["kyc"].model_dump(), "narrative": drafted["narrative"].model_dump(),
            "provider": drafted["provider"], "model": drafted["model"], "requires_compliance_hitl": True,
            "redactions": guarded.redactions + drafted["redactions"], "groundedness": {},
        }
        draft, out_events = middleware.check_output(raw, canary, ids, amounts, dates)
        draft.guardrail_events = sorted(set(guarded.events + drafted["events"] + out_events))
        self.drafts[draft.draft_id] = draft
        self.gateway.record_tokens(principal.sub, 1500)
        audit.security_event("investigation.completed", "info", sub=principal.sub, account_id=req.account_id,
                             draft_id=draft.draft_id, provider=draft.provider, risk=draft.risk_score,
                             ms=int((time.monotonic() - t0) * 1000))
        return draft

    def kyc_screen(self, principal: Principal, account_id: str):
        self.gateway.check_rate(principal.sub)
        self._authorize(principal, "kyc.screen")
        res = self.kyc.screen(principal, account_id)  # ReBAC enforced inside
        audit.security_event("kyc.screened", "info", sub=principal.sub, account_id=account_id, overall=res.overall)
        return res

    # -- HITL ---------------------------------------------------------------------------------------
    def decide(self, principal: Principal, draft_id: str, req: DecisionRequest) -> SARDraft:
        draft = self.drafts.get(draft_id)
        if draft is None:
            raise KeyError(draft_id)
        require_account_access(principal, draft.account_id)
        if req.decision == "approve":
            # Even an approval never files: it marks the draft ready for the system of record.
            self._authorize(principal, "sar.file", human_approval={"approved": True, "approver_role": principal.role})
            draft.status = "APPROVED_FOR_FILING"
        else:
            self._authorize(principal, "sar.draft")
            draft.status = "REJECTED"
        audit.security_event("hitl.decision", "info", sub=principal.sub, draft_id=draft_id, decision=req.decision)
        return draft

    def request_freeze(self, principal: Principal, account_id: str, req: FreezeRequest) -> dict:
        require_account_access(principal, account_id)
        self._authorize(principal, "sar.draft")  # anyone who can investigate may *request*
        fid = f"FRZ-{uuid.uuid4().hex[:8].upper()}"
        self.freezes[fid] = {"freeze_id": fid, "account_id": account_id, "exposure_usd": req.exposure_usd,
                             "reason": req.reason, "requested_by": principal.sub, "approvers": [],
                             "status": "PENDING_APPROVAL", "executed": False}
        audit.security_event("freeze.requested", "medium", sub=principal.sub, account_id=account_id, freeze_id=fid)
        return self.freezes[fid]

    def approve_freeze(self, principal: Principal, freeze_id: str) -> dict:
        f = self.freezes[freeze_id]
        approvers = sorted(set(f["approvers"]) | {principal.sub})
        approval = {"approved": True, "approver_role": principal.role, "approvers": approvers}
        d = policy.evaluate("account.freeze", principal.role, exposure_usd=f["exposure_usd"], human_approval=approval)
        if d.reason.startswith("dual_approval"):
            f["approvers"], f["status"] = approvers, "PENDING_SECOND_APPROVAL"
            return f
        if not d.allow:
            raise PolicyDenied(d.reason, d.requires_hitl)
        f["approvers"], f["status"] = approvers, "APPROVED_PENDING_EXECUTION"
        f["executed"] = False  # this service never freezes accounts; core banking executes after approval
        audit.security_event("freeze.approved", "medium", sub=principal.sub, freeze_id=freeze_id)
        return f
