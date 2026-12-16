"""Analyzer, SAR drafting, HITL approval and API tests. The LLM is always mocked."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.agents.aml_analyzer import AMLAnalyzer
from app.agents.sar_drafter import build_evidence, check_citations
from app.guardrails.middleware import AI_LABEL
from app.hitl import APPROVED, NEEDS_REVISION, PENDING, REJECTED, ApprovalError
from app.llm_router import LLMRouterError
from app.main import create_app
from app.masking import contains_unmasked_pan, mask_account_number, mask_text
from app.service import InvestigationService, User

TEST_CARDS = ("4111 1111 1111 1111", "5555-5555-5555-4444", "378282246310005", "6011 1111 1111 1117")

INVESTIGATOR = User("inv.test", "investigator", "test-key-investigator")
OFFICER = User("co.test", "compliance_officer", "test-key-officer")
OFFICER2 = User("co2.test", "compliance_officer", "test-key-officer2")


class RecordingLLM:
    """Fake LLM that records what it was sent and returns a fixed narrative."""

    def __init__(self, text: str | None = None, error: Exception | None = None):
        self.text, self.error, self.calls = text, error, []

    def __call__(self, messages, system=None):
        self.calls.append({"messages": messages, "system": system})
        if self.error:
            raise self.error
        return SimpleNamespace(text=self.text, provider="claude", usage={})


GOOD_9042 = (
    "Account ACC-9042 received four cash deposits of $9,800.00 each, below the $10,000.00 "
    "reporting threshold, at four different branches [TXN-00035] [TXN-00039] [TXN-00041] "
    "[TXN-00045]. The deposits totalled $39,200.00. On the next day the account sent an "
    "outbound wire of $37,500.00 to Synthetic Offshore Holdings Ltd in jurisdiction AE "
    "[TXN-00048], which matches screening list entry SYN-SAN-002. The activity is consistent "
    "with structuring and rapid movement of funds."
)


@pytest.fixture
def make_service():
    def build(llm=None, **kw):
        return InvestigationService(
            store_path=":memory:", users=[INVESTIGATOR, OFFICER, OFFICER2], llm=llm, **kw
        )

    return build


@pytest.fixture
def analyzer():
    return AMLAnalyzer()


# ------------------------------------------------------------ analysis


class TestAnalyzer:
    def test_structuring_smurfing_and_velocity_on_acc_9042(self, analyzer):
        a = analyzer.analyse("ACC-9042")
        typologies = {f.typology for f in a.findings}
        assert {"structuring", "smurfing", "rapid_movement", "velocity_spike", "cross_border_wire"} <= typologies
        structuring = next(f for f in a.findings if f.typology == "structuring")
        assert structuring.transaction_ids == ["TXN-00035", "TXN-00039", "TXN-00041", "TXN-00045"]
        assert structuring.metrics["total"] == 39_200.0
        rapid = next(f for f in a.findings if f.typology == "rapid_movement")
        assert rapid.transaction_ids[0] == "TXN-00048" and rapid.metrics["ratio"] > 0.9
        assert a.risk == "HIGH"

    def test_sanctions_screening(self, analyzer):
        hits = {(m.account_id, m.entity_id, m.match_type) for acc in analyzer.accounts() for m in analyzer.screen(acc)}
        assert hits == {("ACC-9042", "SYN-SAN-002", "exact"), ("ACC-5521", "SYN-SAN-001", "exact")}

    def test_name_normalisation(self, analyzer):
        assert analyzer.normalise_name("Minister Dorrin Fakewell") == "dorrin fakewell"
        assert analyzer.normalise_name("KESTREL RIDGE TRADING LLC.") == "kestrel ridge trading"

    def test_alias_and_fuzzy_matching(self, tmp_path):
        import shutil

        from app.agents.aml_analyzer import DEFAULT_DATA_DIR

        shutil.copy(DEFAULT_DATA_DIR / "sanctions_list.csv", tmp_path / "sanctions_list.csv")
        rows = (DEFAULT_DATA_DIR / "aml_transactions.csv").read_text(encoding="utf-8")
        rows = rows.replace("Kestrel Ridge Trading LLC", "KR Trading LLC")  # an alias
        rows = rows.replace("Synthetic Offshore Holdings Ltd", "Synthetic Ofshore Holding Ltd")  # typo
        (tmp_path / "aml_transactions.csv").write_text(rows, encoding="utf-8")
        a = AMLAnalyzer(tmp_path)
        assert [(m.entity_id, m.match_type) for m in a.screen("ACC-5521")] == [("SYN-SAN-001", "alias")]
        fuzzy = a.screen("ACC-9042")
        assert [(m.entity_id, m.match_type) for m in fuzzy] == [("SYN-SAN-002", "fuzzy")]
        assert a.analyse("ACC-9042").risk == "HIGH"

    def test_control_accounts_are_low_risk(self, analyzer):
        for acc in ("ACC-1017", "ACC-2210", "ACC-3385"):
            a = analyzer.analyse(acc)
            assert a.risk == "LOW" and not a.findings and not a.screening

    def test_thresholds_are_configurable(self):
        from app.agents.aml_analyzer import Thresholds

        strict = AMLAnalyzer(thresholds=Thresholds(structuring_min_count=5))
        assert not strict.detect_structuring("ACC-9042")

    def test_unknown_account(self, analyzer):
        with pytest.raises(KeyError):
            analyzer.analyse("ACC-0000")


# ------------------------------------------------------------ masking


class TestMasking:
    def test_card_numbers_never_leave_the_data_layer(self, analyzer):
        for acc in analyzer.accounts():
            for txn in analyzer.transactions(acc):
                assert "card_number" not in txn
                assert not contains_unmasked_pan(str(txn))
        memos = [t["memo"] for t in analyzer.transactions("ACC-1017")]
        assert sum("[REDACTED_CARD]" in m for m in memos) == 4

    def test_mask_helpers(self):
        assert mask_account_number("EXT-AE-77120") == "****7120"
        assert mask_account_number("") == ""
        assert "[REDACTED_CARD]" in mask_text(f"paid with {TEST_CARDS[0]}")

    def test_nothing_unmasked_reaches_the_llm(self, make_service):
        llm = RecordingLLM(GOOD_9042)
        svc = make_service(llm)
        svc.draft_sar(INVESTIGATOR.principal, "ACC-9042")
        sent = str(llm.calls[0])
        assert not contains_unmasked_pan(sent)
        assert "EXT-AE-77120" not in sent and "****7120" in sent
        for card in TEST_CARDS:
            assert card not in sent


# ------------------------------------------------------------ drafting


class TestDrafting:
    def test_grounded_llm_draft_goes_to_pending(self, make_service):
        llm = RecordingLLM(GOOD_9042)
        case = make_service(llm).draft_sar(INVESTIGATOR.principal, "ACC-9042")
        assert case.status == PENDING and case.provider == "claude"
        assert case.citation_check["passed"]
        assert set(case.citation_check["cited_ids"]) == set(case.flagged_ids)
        assert "TXN-00035" in llm.calls[0]["messages"][0]["content"]  # evidence was sent
        assert AI_LABEL in case.narrative

    def test_invented_citation_or_amount_needs_revision(self, make_service):
        bad = GOOD_9042 + " A further deposit of $12,345.00 was made [TXN-09999]."
        case = make_service(RecordingLLM(bad)).draft_sar(INVESTIGATOR.principal, "ACC-9042")
        assert case.status == NEEDS_REVISION
        check = case.citation_check
        assert check["invalid_ids"] == ["TXN-09999"]
        assert check["unsupported_amounts"] == ["$12,345.00"]

    def test_missing_flagged_citation_needs_revision(self, make_service):
        partial = "Account ACC-9042 made a cash deposit of $9,800.00 [TXN-00035]."
        case = make_service(RecordingLLM(partial)).draft_sar(INVESTIGATOR.principal, "ACC-9042")
        assert case.status == NEEDS_REVISION
        assert "TXN-00048" in case.citation_check["missing_ids"]

    def test_falls_back_to_template_when_no_llm(self, make_service):
        svc = make_service(RecordingLLM(error=LLMRouterError("both down")))
        case = svc.draft_sar(INVESTIGATOR.principal, "ACC-9042")
        assert case.provider == "template" and case.fallback_reason == "no LLM provider reachable"
        assert case.status == PENDING and case.citation_check["passed"]

    def test_falls_back_to_template_when_output_blocked(self, make_service):
        def leaky(messages, system=None):
            marker = system.split("Internal marker ")[1].split(":")[0]
            return SimpleNamespace(text=f"{GOOD_9042} {marker}", provider="claude", usage={})

        case = make_service(leaky).draft_sar(INVESTIGATOR.principal, "ACC-9042")
        assert case.provider == "template" and "L6.3" in case.fallback_reason

    @pytest.mark.parametrize("account", ["ACC-9042", "ACC-5521"])
    def test_template_mode_is_always_grounded(self, make_service, account):
        case = make_service().draft_sar(INVESTIGATOR.principal, account, mode="template")
        assert case.status == PENDING and case.citation_check["passed"]

    def test_no_draft_for_clean_account(self, make_service):
        with pytest.raises(ValueError):
            make_service().draft_sar(INVESTIGATOR.principal, "ACC-2210", mode="template")

    def test_check_citations_directly(self, analyzer):
        analysis = analyzer.analyse("ACC-5521")
        evidence = build_evidence(analysis, analyzer.transactions("ACC-5521"), 10_000)
        assert check_citations("Wire of $48,250.00 [TXN-00044].", evidence).passed
        assert check_citations("Wire of $48,250.00.", evidence).issues


# ------------------------------------------------------------ HITL


class TestApproval:
    @pytest.fixture
    def pending(self, make_service):
        svc = make_service()
        case = svc.draft_sar(INVESTIGATOR.principal, "ACC-9042", mode="template")
        assert case.status == PENDING
        return svc, case

    def test_compliance_officer_approves(self, pending):
        svc, case = pending
        approved = svc.approve_sar(OFFICER.principal, case.sar_id, "Evidence and citations verified.")
        assert approved.status == APPROVED and approved.decided_by == "co.test"
        actions = [e["action"] for e in svc.sar_events(OFFICER.principal, case.sar_id)]
        assert actions == ["drafted", "approve_sar"]

    def test_investigator_cannot_approve(self, pending):
        svc, case = pending
        with pytest.raises(ApprovalError, match="Compliance Officer"):
            svc.approve_sar(INVESTIGATOR.principal, case.sar_id, "Looks fine to me, approving.")
        assert svc.store.get(case.sar_id).status == PENDING

    def test_comment_is_required(self, pending):
        svc, case = pending
        with pytest.raises(ApprovalError, match="comment"):
            svc.approve_sar(OFFICER.principal, case.sar_id, "ok")

    def test_decision_is_final(self, pending):
        svc, case = pending
        svc.reject_sar(OFFICER.principal, case.sar_id, "Insufficient evidence of intent.")
        assert svc.store.get(case.sar_id).status == REJECTED
        with pytest.raises(ApprovalError):
            svc.approve_sar(OFFICER2.principal, case.sar_id, "Overriding the rejection now.")

    def test_needs_revision_cannot_be_approved(self, make_service):
        svc = make_service(RecordingLLM("Account ACC-9042 [TXN-00035]."))
        case = svc.draft_sar(INVESTIGATOR.principal, "ACC-9042")
        with pytest.raises(ApprovalError, match=NEEDS_REVISION):
            svc.approve_sar(OFFICER.principal, case.sar_id, "Approving anyway for speed.")

    def test_drafter_cannot_decide_own_sar(self, make_service):
        svc = make_service()
        case = svc.draft_sar(INVESTIGATOR.principal, "ACC-9042", mode="template")
        # Simulate a dual-role user: same id as the drafter, officer role.
        from app.guardrails.middleware import Principal

        dual = Principal("inv.test", frozenset({"compliance_officer"}))
        with pytest.raises(ApprovalError, match="drafted"):
            svc.approve_sar(dual, case.sar_id, "Self approval should be blocked.")

    def test_officer_cannot_draft(self, make_service):
        with pytest.raises(PermissionError):
            make_service().draft_sar(OFFICER.principal, "ACC-9042", mode="template")

    def test_unassigned_investigator_is_refused(self, make_service):
        svc = make_service(assignments={"inv.test": ["ACC-5521"]})
        with pytest.raises(PermissionError, match="not assigned"):
            svc.draft_sar(INVESTIGATOR.principal, "ACC-9042", mode="template")
        assert [a.account_id for a in svc.portfolio(INVESTIGATOR.principal)] == ["ACC-5521"]


# ------------------------------------------------------------ API


class TestAPI:
    @pytest.fixture
    def client(self, make_service):
        return TestClient(create_app(make_service(RecordingLLM(GOOD_9042))))

    @staticmethod
    def h(user: User) -> dict[str, str]:
        return {"X-API-Key": user.api_key}

    def test_requires_api_key(self, client):
        assert client.get("/accounts").status_code == 401
        assert client.get("/accounts", headers={"X-API-Key": "wrong"}).status_code == 401

    def test_end_to_end_draft_and_approve(self, client):
        accounts = client.get("/accounts", headers=self.h(INVESTIGATOR)).json()
        assert accounts[0]["risk"] == "HIGH"
        txns = client.get("/accounts/ACC-1017/transactions", headers=self.h(INVESTIGATOR)).json()
        assert not any(contains_unmasked_pan(str(t)) for t in txns)

        r = client.post("/sars", json={"account_id": "ACC-9042"}, headers=self.h(INVESTIGATOR))
        assert r.status_code == 201 and r.json()["status"] == PENDING
        sar_id = r.json()["sar_id"]

        denied = client.post(f"/sars/{sar_id}/approve", json={"comment": "self approve attempt"}, headers=self.h(INVESTIGATOR))
        assert denied.status_code == 409

        ok = client.post(f"/sars/{sar_id}/approve", json={"comment": "Citations verified against records."}, headers=self.h(OFFICER))
        assert ok.status_code == 200 and ok.json()["status"] == APPROVED

    def test_bad_requests(self, client):
        assert client.post("/sars", json={"account_id": "ACC-2210"}, headers=self.h(INVESTIGATOR)).status_code == 400
        assert client.post("/sars", json={"account_id": "DROP TABLE"}, headers=self.h(INVESTIGATOR)).status_code == 422
        assert client.post("/sars", json={"account_id": "ACC-9042"}, headers=self.h(OFFICER)).status_code == 403
        assert client.get("/sars/SAR-NOPE", headers=self.h(OFFICER)).status_code == 404
