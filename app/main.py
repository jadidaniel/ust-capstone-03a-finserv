"""FastAPI entry point: ``uvicorn app.main:app --reload``.

Every endpoint needs an ``X-API-Key`` header for a user in ``FINSERV_USERS``.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from app.guardrails.middleware import GuardrailViolation, Principal
from app.hitl import ApprovalError
from app.service import InvestigationService


class DraftRequest(BaseModel):
    account_id: str = Field(pattern=r"^ACC-\d{4}$")
    mode: Literal["llm", "template"] = "llm"


class Decision(BaseModel):
    comment: str = Field(min_length=1, max_length=2000)


def create_app(service: InvestigationService | None = None) -> FastAPI:
    api = FastAPI(title="FinServ AML/KYC Investigation Assistant", version="0.1.0")

    @lru_cache(maxsize=1)
    def get_service() -> InvestigationService:
        return service or InvestigationService()

    def principal(x_api_key: str | None = Header(default=None)) -> Principal:
        try:
            return get_service().authenticate(x_api_key)
        except PermissionError:
            raise HTTPException(status_code=401, detail="invalid or missing API key")

    def guarded(fn, *args) -> Any:
        try:
            return fn(*args)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except ApprovalError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except KeyError:
            raise HTTPException(status_code=404, detail="not found")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except GuardrailViolation as exc:
            code = 429 if exc.result.control_id in ("L1.2", "L1.3") else 403
            raise HTTPException(status_code=code, detail=f"blocked by guardrail {exc.result.control_id}")

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @api.get("/accounts")
    def accounts(p: Principal = Depends(principal)) -> list[dict[str, Any]]:
        results = guarded(get_service().portfolio, p)
        return [
            {
                "account_id": a.account_id,
                "risk": a.risk,
                "typologies": sorted({f.typology for f in a.findings}),
                "screening_hits": [m.entity_id for m in a.screening],
            }
            for a in results
        ]

    @api.get("/accounts/{account_id}/analysis")
    def analysis(account_id: str, p: Principal = Depends(principal)) -> dict[str, Any]:
        return guarded(get_service().analyse, p, account_id).to_dict()

    @api.get("/accounts/{account_id}/transactions")
    def transactions(account_id: str, p: Principal = Depends(principal)) -> list[dict[str, Any]]:
        return guarded(get_service().transactions, p, account_id)

    @api.post("/sars", status_code=201)
    def draft(body: DraftRequest, p: Principal = Depends(principal)) -> dict[str, Any]:
        return guarded(get_service().draft_sar, p, body.account_id, body.mode).to_dict()

    @api.get("/sars")
    def list_sars(status: str | None = None, p: Principal = Depends(principal)) -> list[dict[str, Any]]:
        return [c.to_dict() for c in guarded(get_service().list_sars, p, status)]

    @api.get("/sars/{sar_id}")
    def get_sar(sar_id: str, p: Principal = Depends(principal)) -> dict[str, Any]:
        return guarded(get_service().get_sar, p, sar_id).to_dict()

    @api.get("/sars/{sar_id}/events")
    def events(sar_id: str, p: Principal = Depends(principal)) -> list[dict[str, Any]]:
        return guarded(get_service().sar_events, p, sar_id)

    @api.post("/sars/{sar_id}/approve")
    def approve(sar_id: str, body: Decision, p: Principal = Depends(principal)) -> dict[str, Any]:
        return guarded(get_service().approve_sar, p, sar_id, body.comment).to_dict()

    @api.post("/sars/{sar_id}/reject")
    def reject(sar_id: str, body: Decision, p: Principal = Depends(principal)) -> dict[str, Any]:
        return guarded(get_service().reject_sar, p, sar_id, body.comment).to_dict()

    return api


app = create_app()
