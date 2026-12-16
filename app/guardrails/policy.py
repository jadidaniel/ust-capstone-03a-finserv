"""Control 13: policy-as-code for every action and tool call (Cedar-style semantics).

* Default deny. A request needs at least one matching ``permit`` rule.
* Any matching ``forbid`` rule wins over every ``permit``.
* A rule can limit the role, the scope (read, write, exec), and a maximum amount (dollar limit).
* Actions may use shell-style wildcards, for example ``delete_*``.

Rules live in ``app/guardrails/policy.json`` so they can be reviewed and changed without touching code.
If the file is missing or invalid the engine denies everything (fail closed).
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    rule_id: str | None = None


class PolicyEngine:
    def __init__(self, rules: Iterable[Mapping[str, Any]] = (), action_scopes: Mapping[str, str] | None = None) -> None:
        self.rules = [dict(r) for r in rules]
        self.action_scopes = dict(action_scopes or {})

    @classmethod
    def from_file(cls, path: str | Path) -> "PolicyEngine":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            return cls(data["rules"], data.get("action_scopes", {}))
        except (OSError, ValueError, KeyError, TypeError):
            return cls()  # no rules loaded: everything is denied

    def scope_of(self, action: str, declared: str | None = None) -> str:
        return declared or self.action_scopes.get(action, "read")

    @staticmethod
    def _matches(rule: Mapping[str, Any], roles: set[str], action: str, scope: str) -> bool:
        if not any(fnmatch.fnmatch(action, pat) for pat in rule.get("actions", [])):
            return False
        rroles = set(rule.get("roles", []))
        if rroles and not roles & rroles:
            return False
        rscope = rule.get("scope", "*")
        return rscope in ("*", scope)

    def decide(self, *, roles: Iterable[str], action: str, scope: str | None = None, amount: float = 0.0) -> PolicyDecision:
        roles_set, eff_scope = set(roles), self.scope_of(action, scope)
        for r in self.rules:
            if r.get("effect") == "forbid" and self._matches(r, roles_set, action, eff_scope):
                return PolicyDecision(False, f"forbidden by rule {r.get('id')}", r.get("id"))
        for r in self.rules:
            if r.get("effect") != "permit" or not self._matches(r, roles_set, action, eff_scope):
                continue
            cap = r.get("max_amount")
            if cap is not None and amount > cap:
                return PolicyDecision(False, f"amount exceeds limit of rule {r.get('id')}", r.get("id"))
            return PolicyDecision(True, f"permitted by rule {r.get('id')}", r.get("id"))
        return PolicyDecision(False, f"no permit rule for {action!r} ({eff_scope}) with these roles")
