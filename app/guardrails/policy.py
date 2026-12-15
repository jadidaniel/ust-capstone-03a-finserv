"""L4 / control 13 (policy-as-code) and control 14 (HITL). Mirrors policies/aml_policy.rego."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache

from .. import config


@lru_cache(maxsize=1)
def load_policy() -> dict:
    return json.loads((config.POLICY_DIR / "aml_policy.json").read_text(encoding="utf-8"))


@dataclass
class Decision:
    allow: bool
    reason: str = "ok"
    requires_hitl: bool = False
    details: dict = field(default_factory=dict)


def evaluate(tool: str, role: str, *, exposure_usd: float = 0.0, human_approval: dict | None = None,
             days: int | None = None) -> Decision:
    pol = load_policy()
    spec = pol["tools"].get(tool)
    if spec is None:
        return Decision(False, f"unknown_tool:{tool}")  # default deny
    if role not in spec["roles"]:
        return Decision(False, f"role_not_permitted:{role}")
    if days is not None and days > pol["limits"]["max_days_window"]:
        return Decision(False, "window_exceeds_policy_limit")

    approval = human_approval or {}
    if spec["hitl"] or tool in pol["never_automatic"]:
        approved = approval.get("approved") is True and approval.get("approver_role") == "compliance_officer"
        if not approved:
            return Decision(False, "human_approval_required", requires_hitl=True)
        if tool == "account.freeze" and exposure_usd > pol["limits"]["freeze_single_approver_max_usd"]:
            approvers = {a for a in approval.get("approvers", []) if a}
            if len(approvers) < 2:
                return Decision(False, "dual_approval_required_over_limit", requires_hitl=True,
                                details={"limit_usd": pol["limits"]["freeze_single_approver_max_usd"]})
    return Decision(True)
