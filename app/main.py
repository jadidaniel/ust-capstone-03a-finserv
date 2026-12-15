"""FastAPI app. Run: uvicorn app.main:app --reload"""
from __future__ import annotations

from fastapi import Depends, FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import config
from .guardrails import auth, sandbox
from .guardrails.controls import verify_controls
from .guardrails.errors import GuardrailViolation, PolicyDenied
from .guardrails.gateway import BudgetExceeded, Gateway, RateLimited
from .guardrails.rag_memory import MemoryError_
from .schemas import DecisionRequest, ErrorResponse, FreezeRequest, InvestigateRequest, KYCResult, SARDraft
from .service import InvestigationService

app = FastAPI(title="FinServ AML/KYC Investigation Assistant", version="1.0.0",
              description="AI copilot that drafts SAR narratives for Compliance Officer HITL sign-off. Never files or freezes.")
_service: InvestigationService | None = None


def service() -> InvestigationService:
    global _service
    if _service is None:
        _service = InvestigationService()
    return _service


def current_principal(authorization: str | None = Header(default=None)) -> auth.Principal:
    return auth.authenticate(authorization)


def _err(status: int, code: str, msg: str) -> JSONResponse:
    return JSONResponse(status_code=status, content=ErrorResponse(error=msg, code=code).model_dump())


@app.exception_handler(auth.AuthError)
async def _auth(_: Request, e: auth.AuthError):
    return _err(401, "UNAUTHENTICATED", str(e))


@app.exception_handler(auth.PermissionDenied)
async def _perm(_: Request, e: auth.PermissionDenied):
    return _err(403, "REBAC_DENIED", str(e))


@app.exception_handler(PolicyDenied)
async def _policy(_: Request, e: PolicyDenied):
    return _err(403, "POLICY_DENIED", e.reason)


@app.exception_handler(GuardrailViolation)
async def _guard(_: Request, e: GuardrailViolation):
    return _err(422, e.code, e.message)


@app.exception_handler(RateLimited)
async def _rate(_: Request, e: RateLimited):
    return _err(429, "RATE_LIMITED", str(e))


@app.exception_handler(BudgetExceeded)
async def _budget(_: Request, e: BudgetExceeded):
    return _err(429, "BUDGET_EXCEEDED", str(e))


@app.exception_handler(MemoryError_)
async def _mem(_: Request, e: MemoryError_):
    return _err(422, "MEMORY_WRITE_REJECTED", str(e))


@app.exception_handler(KeyError)
async def _nf(_: Request, e: KeyError):
    return _err(404, "NOT_FOUND", str(e))


# ---------------------------------------------------------------------------------------------
@app.get("/healthz")
def healthz():
    from . import llm_router

    return {"status": "ok", "mode": config.GUARDRAILS_MODE, "llm_mode": config.LLM_MODE,
            "primary_model": config.PRIMARY_MODEL, "fallback_model": config.FALLBACK_MODEL,
            "circuit_breaker": llm_router.BREAKER.state, "sandbox": sandbox.sandbox_status(), **Gateway.zdr_status()}


class DevTokenRequest(BaseModel):
    sub: str


@app.post("/api/v1/dev/token")
def dev_token(req: DevTokenRequest):
    """Dev/test only (AUTH_MODE=dev_hs256). Disabled when real OIDC is configured."""
    if config.AUTH_MODE != "dev_hs256":
        return _err(404, "NOT_FOUND", "disabled")
    return {"access_token": auth.issue_dev_token(req.sub), "token_type": "bearer"}


@app.get("/api/v1/accounts")
def accounts(p: auth.Principal = Depends(current_principal)):
    return {"accounts": service().ledger.accounts_for(p), "user": p.sub, "role": p.role}


@app.post("/api/v1/investigate", response_model=SARDraft)
def investigate(req: InvestigateRequest, p: auth.Principal = Depends(current_principal)):
    return service().investigate(p, req)


@app.get("/api/v1/kyc/{account_id}", response_model=KYCResult)
def kyc(account_id: str, p: auth.Principal = Depends(current_principal)):
    """KYC screening only: name (sanctions/PEP + DOB), address, and image (perceptual-hash) checks."""
    return service().kyc_screen(p, account_id)


@app.get("/api/v1/drafts/{draft_id}", response_model=SARDraft)
def get_draft(draft_id: str, p: auth.Principal = Depends(current_principal)):
    d = service().drafts[draft_id]
    auth.require_account_access(p, d.account_id)
    return d


@app.post("/api/v1/drafts/{draft_id}/decision", response_model=SARDraft)
def decide(draft_id: str, req: DecisionRequest, p: auth.Principal = Depends(current_principal)):
    return service().decide(p, draft_id, req)


@app.post("/api/v1/accounts/{account_id}/freeze-request")
def freeze_request(account_id: str, req: FreezeRequest, p: auth.Principal = Depends(current_principal)):
    return service().request_freeze(p, account_id, req)


@app.post("/api/v1/freeze-requests/{freeze_id}/approve")
def freeze_approve(freeze_id: str, p: auth.Principal = Depends(current_principal)):
    return service().approve_freeze(p, freeze_id)


class MemoryWrite(BaseModel):
    account_id: str
    fact: str
    txn_ids: list[str]


@app.post("/api/v1/memory")
def memory_write(req: MemoryWrite, p: auth.Principal = Depends(current_principal)):
    auth.require_account_access(p, req.account_id)
    s = service()
    return s.memory.write(req.account_id, req.fact, req.txn_ids, s.ledger.known_txn_ids(), p.sub)


@app.delete("/api/v1/memory/{account_id}")
def memory_erase(account_id: str, p: auth.Principal = Depends(current_principal)):
    service()._authorize(p, "memory.erase", human_approval={"approved": True, "approver_role": p.role})
    return {"erased": service().memory.erase(account_id)}


@app.get("/api/v1/controls")
def controls(_: auth.Principal = Depends(current_principal)):
    results = verify_controls()
    return {"total": len(results), "passed": sum(r["passed"] for r in results), "controls": results}


@app.post("/api/v1/smoke-test")
def smoke_test(p: auth.Principal = Depends(current_principal)):
    from . import llm_router

    draft = service().investigate(p, InvestigateRequest(account_id="ACC-9042", days=30)) if p.can_view("ACC-9042") else None
    return {"ok": draft is not None, "provider": draft.provider if draft else None,
            "circuit_breaker": llm_router.BREAKER.state, "requires_compliance_hitl": True}
