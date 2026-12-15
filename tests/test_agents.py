from app.agents.sanctions_screen import SanctionsScreener
from app.agents.txn_analyzer import analyze
from app.guardrails.auth import Principal
from app.guardrails.pii_vault import PIIVault, contains_pii
from app.ledger import Ledger

CO = Principal("co-001", "compliance_officer", "t", ("*",))


def types(acc, days=30):
    return {a.type: a for a in analyze(Ledger(), CO, acc, days, PIIVault())["anomalies"]}


def test_structuring_acc_9042_exact_txn_ids():
    a = types("ACC-9042")["STRUCTURING"]
    assert a.txn_ids == ["TXN-0001", "TXN-0002", "TXN-0003", "TXN-0004"]
    assert a.total_amount == 39200.0 and a.severity == "HIGH"
    assert all(e.timestamp.startswith("2026-12-0") for e in a.evidence)


def test_mule_velocity_and_round_trip():
    assert {"MULE_PASS_THROUGH", "VELOCITY"} <= set(types("ACC-7731"))
    assert "ROUND_TRIPPING" in types("ACC-3108")


def test_clean_accounts_have_no_anomalies():
    assert types("ACC-1204") == {} and types("ACC-5520") == {}


def test_window_respected():
    assert types("ACC-9042", days=2) == {}  # deposits are older than 2 days from as-of


def test_memos_are_redacted_by_analyzer():
    ledger = Ledger()
    raw = " ".join(t["memo"] for t in ledger.fetch(CO, "ACC-5520", 30))
    assert contains_pii(raw)  # seeded PII really is present in the ledger (runtime-synthesised)
    assert not contains_pii(PIIVault().redact(raw).text)


def test_sanctions_fuzzy_matching():
    hits = {h.counterparty: h for h in SanctionsScreener().screen(
        ["Nord Star Trading LLC", "Rajendra V. Malhotra", "Kiran Rao", "Helix Trading FZE"])}
    assert hits["Nord Star Trading LLC"].decision == "MATCH" and hits["Nord Star Trading LLC"].entity_id == "SAN-001"
    assert hits["Rajendra V. Malhotra"].list_type == "PEP"
    assert hits["Kiran Rao"].decision == "CLEAR"
