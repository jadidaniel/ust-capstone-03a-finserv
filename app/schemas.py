"""API contract (contract-first). Export with `python scripts/export_openapi.py` -> docs/openapi.json."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class Evidence(BaseModel):
    txn_id: str
    timestamp: str
    amount: float
    currency: str = "USD"
    channel: str = ""
    counterparty: str = ""
    memo: str = ""  # redacted before it ever reaches an LLM or the client


class Anomaly(BaseModel):
    type: Literal["STRUCTURING", "VELOCITY", "MULE_PASS_THROUGH", "ROUND_TRIPPING"]
    severity: Literal["HIGH", "MEDIUM", "LOW"]
    description: str
    txn_ids: list[str]
    evidence: list[Evidence]
    total_amount: float


class SanctionsHit(BaseModel):
    counterparty: str
    matched_name: str | None = None
    entity_id: str | None = None
    list_type: Literal["SANCTION", "PEP"] | None = None
    score: float = 0.0
    decision: Literal["MATCH", "REVIEW", "CLEAR"] = "CLEAR"
    basis: str = ""  # e.g. "DOB corroborates" for customer name screening


class KYCFinding(BaseModel):
    check: Literal["NAME", "ADDRESS", "IMAGE", "PROFILE"]
    rule: str
    severity: Literal["HIGH", "MEDIUM", "LOW"]
    detail: str  # never contains the street address or the customer's name (safe to send to an LLM)
    score: float | None = None
    reference: str = ""


class KYCResult(BaseModel):
    customer_id: str | None = None
    account_id: str
    customer_name: str = ""
    address: str = ""
    name_screening: SanctionsHit | None = None
    findings: list[KYCFinding] = Field(default_factory=list)
    images_checked: int = 0
    kyc_risk_score: int = 0
    overall: Literal["CLEAR", "REVIEW", "ESCALATE"] = "CLEAR"


class SARNarrative(BaseModel):
    who: str
    what: str
    when: str
    where: str
    why: str
    cited_txn_ids: list[str] = Field(default_factory=list)


class SARDraft(BaseModel):
    draft_id: str
    account_id: str
    generated_at: str
    risk_score: int
    anomalies: list[Anomaly]
    sanctions: list[SanctionsHit]
    kyc: KYCResult | None = None
    narrative: SARNarrative
    provider: str  # claude | ollama_fallback | deterministic_template
    model: str
    requires_compliance_hitl: Literal[True] = True
    ai_generated: Literal[True] = True
    ai_label: str = "AI-generated draft — requires Compliance Officer review. Not filed."
    status: Literal["PENDING_REVIEW", "APPROVED_FOR_FILING", "REJECTED"] = "PENDING_REVIEW"
    redactions: int = 0
    groundedness: dict = Field(default_factory=dict)
    guardrail_events: list[str] = Field(default_factory=list)


class InvestigateRequest(BaseModel):
    account_id: str = Field(pattern=r"^ACC-\d{3,10}$")
    days: int = Field(default=30, ge=1, le=365)
    investigator_notes: str = Field(default="", max_length=4000)


class DecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    comment: str = Field(default="", max_length=2000)


class FreezeRequest(BaseModel):
    reason: str = Field(max_length=2000)
    exposure_usd: float = Field(ge=0)


class ErrorResponse(BaseModel):
    error: str
    code: str
    requires_compliance_hitl: bool = True
