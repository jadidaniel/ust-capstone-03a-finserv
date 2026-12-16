"""Investigation service: wires the analyzer, guardrails, SAR drafter and HITL store.

Users come from ``FINSERV_USERS`` (``user_id:role:api_key`` entries separated by
``;``). Without it, demo users with random per-process keys are created, which
is what the Streamlit app uses. Keys are held only as SHA-256 hashes inside the
guardrail middleware.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from app.agents.aml_analyzer import DEFAULT_DATA_DIR, AccountAnalysis, AMLAnalyzer, Thresholds
from app.agents.identity_classifier import IdentityClassifier
from app.agents.tamper_cnn import DEFAULT_MODEL_PATH, TAMPERED, TamperDetector
from app.agents.identity_verifier import (
    Signal,
    IdentityResult,
    IdentityVerifier,
    PhotoResult,
    Registry,
    check_photo,
)
from app.agents.sar_drafter import SARDrafter
from app.guardrails.middleware import (
    DEFAULT_ROLE_ACTIONS,
    GuardrailConfig,
    GuardrailMiddleware,
    Principal,
    RelationStore,
    ToolCall,
    hash_api_key,
)
from app.hitl import SARCase, SARStore

DEFAULT_STORE = Path(__file__).resolve().parents[1] / "data" / "sar_cases.duckdb"

ROLE_LABELS = {
    "investigator": "AML Investigator",
    "compliance_officer": "Compliance Officer",
}

ROLE_ACTIONS = {
    **DEFAULT_ROLE_ACTIONS,
    "investigator": DEFAULT_ROLE_ACTIONS["investigator"]
    | {"view_analysis", "draft_sar", "verify_identity", "check_photo"},
    "compliance_officer": frozenset(
        {"view_analysis", "query_cases", "approve_sar", "reject_sar", "verify_identity", "check_photo"}
    ),
}


@dataclass(frozen=True)
class User:
    user_id: str
    role: str
    api_key: str

    @property
    def principal(self) -> Principal:
        return Principal(self.user_id, frozenset({self.role}))

    @property
    def label(self) -> str:
        return f"{self.user_id} ({ROLE_LABELS.get(self.role, self.role)})"


def users_from_env(value: str | None = None) -> list[User]:
    raw = value if value is not None else os.environ.get("FINSERV_USERS", "")
    users = []
    for entry in filter(None, (e.strip() for e in raw.split(";"))):
        parts = entry.split(":", 2)
        if len(parts) != 3 or not all(p.strip() for p in parts):
            raise ValueError("FINSERV_USERS entries must look like user_id:role:api_key")
        users.append(User(parts[0].strip(), parts[1].strip(), parts[2].strip()))
    return users


def demo_users() -> list[User]:
    return [
        User("investigator.demo", "investigator", secrets.token_urlsafe(24)),
        User("officer.demo", "compliance_officer", secrets.token_urlsafe(24)),
        User("officer2.demo", "compliance_officer", secrets.token_urlsafe(24)),
    ]


class InvestigationService:
    def __init__(
        self,
        *,
        data_dir: str | Path | None = None,
        store_path: str | Path | None = None,
        users: Iterable[User] | None = None,
        llm: Callable[..., Any] | None = None,
        thresholds: Thresholds | None = None,
        assignments: dict[str, Iterable[str]] | None = None,
    ) -> None:
        self.analyzer = AMLAnalyzer(data_dir, thresholds)
        base = Path(data_dir) if data_dir else DEFAULT_DATA_DIR
        self.registry = Registry.from_csv(base / "kyc_customers.csv")
        self.classifier = IdentityClassifier().fit(self.registry)
        self.identity = IdentityVerifier(self.registry, self.classifier)
        self._photo_seen: dict[str, int] = {}
        self._tamper: TamperDetector | None = None  # loaded on first photo check
        self._tamper_path = DEFAULT_MODEL_PATH
        self.users = {u.user_id: u for u in (list(users) if users is not None else users_from_env() or demo_users())}

        # Case assignment drives ReBAC (L3.1). Default: every investigator is
        # assigned to every account; officers supervise every account.
        self.relations = RelationStore()
        accounts = self.analyzer.accounts()
        for user in self.users.values():
            if user.role == "investigator":
                assigned = (assignments or {}).get(user.user_id, accounts) if assignments is not None else accounts
                for account in assigned:
                    self.relations.add(f"user:{user.user_id}", "assignee", f"case:{account}")
            elif user.role == "compliance_officer":
                for account in accounts:
                    self.relations.add(f"user:{user.user_id}", "supervisor", f"case:{account}")

        config = GuardrailConfig(
            api_keys={hash_api_key(u.api_key): u.principal for u in self.users.values()},
            relations=self.relations,
            role_actions=dict(ROLE_ACTIONS),
            allowed_tools=frozenset().union(*ROLE_ACTIONS.values()),
            opa_url=os.environ.get("OPA_URL") or None,
        )
        self.middleware = GuardrailMiddleware(config)
        self.drafter = SARDrafter(
            self.middleware, llm, reporting_threshold=self.analyzer.t.reporting_threshold
        )
        path = store_path or os.environ.get("SAR_STORE_PATH") or DEFAULT_STORE
        self.store = SARStore(path, self.middleware)

    # ------------------------------------------------------------ identity

    def authenticate(self, api_key: str | None) -> Principal:
        result = self.middleware.authenticate(api_key)
        if not result.passed:
            raise PermissionError(result.detail)
        return result.value

    def user(self, user_id: str) -> User:
        return self.users[user_id]

    def _require(self, principal: Principal, action: str, account_id: str | None = None) -> None:
        result = self.middleware.evaluate_policy(
            principal, ToolCall(action, resource=f"case:{account_id}" if account_id else None)
        )
        if not result.passed:
            raise PermissionError(result.detail)

    def _assigned(self, principal: Principal, account_id: str) -> bool:
        subject, case = f"user:{principal.user_id}", f"case:{account_id}"
        return any(
            (subject, rel, case) in self.relations._tuples for rel in ("assignee", "supervisor")
        )

    # ------------------------------------------------------------ analysis

    def portfolio(self, principal: Principal) -> list[AccountAnalysis]:
        self._require(principal, "view_analysis")
        return [a for a in self.analyzer.portfolio() if self._assigned(principal, a.account_id)]

    def analyse(self, principal: Principal, account_id: str) -> AccountAnalysis:
        self._require(principal, "view_analysis", account_id)
        if not self._assigned(principal, account_id):
            raise PermissionError("not assigned to this case")
        return self.analyzer.analyse(account_id)

    def transactions(self, principal: Principal, account_id: str) -> list[dict[str, Any]]:
        self._require(principal, "view_analysis", account_id)
        if not self._assigned(principal, account_id):
            raise PermissionError("not assigned to this case")
        return self.analyzer.transactions(account_id)

    # ------------------------------------------------------------ identity

    def verify_identity(
        self, principal: Principal, name: str, address: str, govt_id: str
    ) -> IdentityResult:
        """Classify name / address / government ID as FRAUD or GENUINE. Not case-specific."""
        self._require(principal, "verify_identity")
        return self.identity.verify(name, address, govt_id)

    def tamper_detector(self) -> TamperDetector:
        if self._tamper is None:
            self._tamper = TamperDetector.load_or_train(self._tamper_path)
        return self._tamper

    def check_photo(self, principal: Principal, photo: bytes) -> PhotoResult:
        """Quality, reuse and CNN tamper checks on a photo. Separate from the identity verdict."""
        self._require(principal, "check_photo")
        result = check_photo(photo, self._photo_seen)
        verdict, prob = self.tamper_detector().predict_bytes(photo)
        result.tamper_verdict, result.tamper_probability = verdict, prob
        if verdict == TAMPERED:
            result.signals.append(
                Signal("HIGH", "PHOTO_TAMPER_CNN", f"CNN flags the photo as likely tampered (probability {prob:.0%}).")
            )
        return result

    # ------------------------------------------------------------ SAR

    def draft_sar(self, principal: Principal, account_id: str, mode: str = "llm") -> SARCase:
        self._require(principal, "draft_sar", account_id)
        if not self._assigned(principal, account_id):
            raise PermissionError("not assigned to this case")
        analysis = self.analyzer.analyse(account_id)
        if not analysis.flagged_transaction_ids:
            raise ValueError("no suspicious activity found for this account; nothing to report")
        transactions = self.analyzer.transactions(account_id)

        # Evidence documents belong to the case, so ReBAC lets assignees see them.
        for doc_suffix in [t["transaction_id"] for t in transactions] + ["PROFILE"] + [
            f"FINDING-{i}" for i in range(1, len(analysis.findings) + 1)
        ] + [f"SCREEN-{i}" for i in range(1, len(analysis.screening) + 1)]:
            self.relations.add(f"case:{account_id}", "parent", f"doc:{account_id}-{doc_suffix}")

        user = self.users[principal.user_id]
        draft = self.drafter.draft(user.api_key, analysis, transactions, mode=mode)
        return self.store.save_draft(draft, analysis.risk, principal)

    def list_sars(self, principal: Principal, status: str | None = None) -> list[SARCase]:
        self._require(principal, "view_analysis")
        return [c for c in self.store.list(status) if self._assigned(principal, c.account_id)]

    def get_sar(self, principal: Principal, sar_id: str) -> SARCase:
        case = self.store.get(sar_id)
        self._require(principal, "view_analysis", case.account_id)
        if not self._assigned(principal, case.account_id):
            raise PermissionError("not assigned to this case")
        return case

    def approve_sar(self, principal: Principal, sar_id: str, comment: str) -> SARCase:
        return self.store.approve(sar_id, principal, comment)

    def reject_sar(self, principal: Principal, sar_id: str, comment: str) -> SARCase:
        return self.store.reject(sar_id, principal, comment)

    def sar_events(self, principal: Principal, sar_id: str) -> list[dict[str, Any]]:
        self.get_sar(principal, sar_id)
        return self.store.events(sar_id)
