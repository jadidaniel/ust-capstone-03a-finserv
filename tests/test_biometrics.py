"""Face-match screening tests. Synthetic placeholder faces only; no real person or photo is used."""

from __future__ import annotations

import csv
import shutil
from pathlib import Path

import pytest

from app.agents.narrative import (
    BIOMETRIC_CAVEAT, build_prompt, evidence_text, template_narrative, validate_narrative,
)
from app.biometrics import BiometricError, FaceScreener, MockEmbedder, cosine
from app.models import CaseFile, Finding

ROOT = Path(__file__).resolve().parents[1]
INV = ROOT / "data" / "face_inventory.csv"
PROBES = ROOT / "data" / "faces" / "probes.csv"
FACES = ROOT / "data" / "faces"


@pytest.fixture(scope="module")
def screener() -> FaceScreener:
    return FaceScreener(INV, PROBES, FACES)


def _copy_faces(tmp_path: Path) -> Path:
    dest = tmp_path / "faces"
    shutil.copytree(FACES, dest)
    return dest


def _write_inventory(path: Path, rows: list[dict[str, str]]) -> None:
    cols = ["face_entry_id", "display_name", "category", "list_source", "legal_basis", "face_file", "linked_entity_id"]
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def _row(**over: str) -> dict[str, str]:
    base = {"face_entry_id": "FACE-INV-0001", "display_name": "Fictional One", "category": "FRAUD_WATCH",
            "list_source": "SYNTHETIC-TEST", "legal_basis": "SYNTHETIC-DEMO-NO-REAL-PERSONS",
            "face_file": "inventory/FACE-INV-0001.svg", "linked_entity_id": ""}
    base.update(over)
    return base


# ------------------------------------------------------------------ matching
def test_inventory_has_20_fictional_entries(screener):
    assert len(screener.entries) == 20
    assert {e.list_source for e in screener.entries.values()} == {"SYNTHETIC-TEST"}


def test_same_identity_matches_and_different_identity_does_not(screener):
    emb = MockEmbedder()
    probe = emb.embed((FACES / "probes" / "PRB-0001.svg").read_bytes())
    same = cosine(probe, screener._vectors["FACE-INV-0004"])
    others = [cosine(probe, v) for k, v in screener._vectors.items() if k != "FACE-INV-0004"]
    assert same >= screener.threshold
    assert max(others) < 0.6


def test_flags_two_demo_accounts_and_ignores_the_rest(screener):
    assert [m["entry_id"] for m in screener.screen_account("ACC-9042")] == ["FACE-INV-0004"]
    assert [m["entry_id"] for m in screener.screen_account("ACC-2205")] == ["FACE-INV-0011"]
    assert screener.screen_account("ACC-1001") == []
    assert screener.screen_account("ACC-3310") == []


def test_poor_quality_photo_stays_below_threshold(screener):
    # PRB-0004 is a noisy photo of FACE-INV-0015: similar, but not enough to flag.
    emb = MockEmbedder().embed((FACES / "probes" / "PRB-0004.svg").read_bytes())
    sim = cosine(emb, screener._vectors["FACE-INV-0015"])
    assert 0.7 < sim < screener.threshold
    assert screener.screen_account("ACC-4478") == []


def test_result_never_carries_embeddings_images_paths_or_names(screener):
    m = screener.screen_account("ACC-9042")[0]
    assert set(m) == {"match_id", "probe_id", "account_id", "entry_id", "category", "list_source",
                      "linked_entity_id", "similarity", "status", "requires_human_verification"}
    assert m["status"] == "UNVERIFIED" and m["requires_human_verification"] is True
    flat = repr(m)
    assert "svg" not in flat and "Baskerlay" not in flat and "inventory/" not in flat


def test_threshold_can_be_tightened():
    strict = FaceScreener(INV, PROBES, FACES, threshold=0.99)
    assert strict.screen_account("ACC-9042") == []


def test_real_photo_is_refused_by_mock_embedder():
    with pytest.raises(BiometricError):
        MockEmbedder().embed(b"\x89PNG\r\n\x1a\n not a synthetic placeholder")


# ------------------------------------------------------------------ governance controls
def test_disallowed_list_source_is_refused(tmp_path):
    faces = _copy_faces(tmp_path)
    inv = tmp_path / "inv.csv"
    _write_inventory(inv, [_row(list_source="SOME-REAL-LIST")])
    with pytest.raises(BiometricError, match="not allowed"):
        FaceScreener(inv, faces / "probes.csv", faces)


def test_allowed_source_must_be_configured_explicitly(tmp_path):
    faces = _copy_faces(tmp_path)
    inv = tmp_path / "inv.csv"
    _write_inventory(inv, [_row(list_source="SOME-LICENSED-LIST", legal_basis="documented basis ref 123")])
    ok = FaceScreener(inv, faces / "probes.csv", faces, allowed_list_sources={"SOME-LICENSED-LIST"})
    assert list(ok.entries) == ["FACE-INV-0001"]


def test_legal_basis_is_required(tmp_path):
    faces = _copy_faces(tmp_path)
    inv = tmp_path / "inv.csv"
    _write_inventory(inv, [_row(legal_basis="")])
    with pytest.raises(BiometricError, match="legal_basis"):
        FaceScreener(inv, faces / "probes.csv", faces)


def test_face_file_path_cannot_escape_the_face_directory(tmp_path):
    faces = _copy_faces(tmp_path)
    inv = tmp_path / "inv.csv"
    _write_inventory(inv, [_row(face_file="../inv.csv")])
    with pytest.raises(BiometricError, match="escapes"):
        FaceScreener(inv, faces / "probes.csv", faces)


# ------------------------------------------------------------------ SAR narrative
def _case(matches: list[dict]) -> CaseFile:
    txns = [
        {"txn_id": f"TXN-{i:04d}", "timestamp": f"2026-03-0{i}T10:00:00", "direction": "credit", "currency": "USD",
         "amount": 9500.0, "channel": "cash", "branch": "BR-01", "counterparty_id": "CASH",
         "counterparty_name": "Cash deposit", "narration": "deposit"} for i in (1, 2, 3)
    ]
    f = Finding("STRUCTURING-ACC-9042-1", "STRUCTURING", "ACC-9042", 80,
                "Three cash deposits just below the threshold", tuple(t["txn_id"] for t in txns))
    return CaseFile("ACC-9042", [f], txns, {"transactions": 3, "first": "2026-03-01", "last": "2026-03-03",
                                           "credits": 28500.0, "debits": 0.0}, matches)


def test_template_narrative_flags_match_with_caveat_and_passes_validation(screener):
    case = _case(screener.screen_account("ACC-9042"))
    text = template_narrative(case)
    assert "possible biometric match" in text and BIOMETRIC_CAVEAT in text
    assert "FACE-INV-0004" in text and "PRB-0001" in text
    assert "Baskerlay" not in text  # names never go into the narrative
    assert validate_narrative(text, case.txn_ids, require_biometric_caveat=True) == []


def test_narrative_without_matches_is_unchanged(screener):
    text = template_narrative(_case([]))
    assert "biometric" not in text.lower()
    assert validate_narrative(text, _case([]).txn_ids) == []


def test_validator_demands_the_caveat_when_a_match_exists(screener):
    case = _case(screener.screen_account("ACC-9042"))
    stripped = template_narrative(case).replace(BIOMETRIC_CAVEAT, "").replace("human verification", "review")
    issues = validate_narrative(stripped, case.txn_ids, require_biometric_caveat=True)
    assert any("human verification" in i for i in issues)


@pytest.mark.parametrize("claim", [
    "The customer was identified as the watchlist subject.",
    "The customer is the same person as the listed entry.",
    "This is a confirmed face match for the account.",
])
def test_validator_rejects_identification_claims(screener, claim):
    case = _case(screener.screen_account("ACC-9042"))
    text = template_narrative(case).replace("## Why", "## Why\n" + claim, 1)
    assert any("identification" in i for i in validate_narrative(text, case.txn_ids, require_biometric_caveat=True))


def test_llm_evidence_and_prompt_carry_the_biometric_rules(screener):
    case = _case(screener.screen_account("ACC-9042"))
    ev = evidence_text(case)
    assert "BIOMETRIC SCREENING" in ev and "FACE-MATCH-PRB-0001-FACE-INV-0004" in ev
    assert "Baskerlay" not in ev
    assert "human verification" in build_prompt(case)


# ------------------------------------------------------------------ integration (needs DuckDB)
def test_face_match_never_changes_the_risk_ranking(screener):
    pytest.importorskip("duckdb")
    from app.analytics import AMLAnalyzer

    tx, san = ROOT / "data" / "aml_transactions.csv", ROOT / "data" / "sanctions_list.csv"
    with_faces, without = AMLAnalyzer(tx, san, face_screener=screener), AMLAnalyzer(tx, san)
    try:
        assert with_faces.account_risk() == without.account_risk()
        assert with_faces.build_case("ACC-9042").face_matches
        assert without.build_case("ACC-9042").face_matches == []
        assert with_faces.build_case("ACC-4478").face_matches == []
    finally:
        with_faces.close()
        without.close()


def test_service_drafts_a_sar_that_flags_the_face_match(tmp_path):
    pytest.importorskip("duckdb")
    from app.service import InvestigationService

    svc = InvestigationService(audit_path=tmp_path / "audit.jsonl", db_path=tmp_path / "app.db", obo_secret="x" * 40)
    out = svc.draft("analyst1", "ACC-9042", "template")
    assert out.ok and out.issues == []
    assert "possible biometric match" in out.narrative and "human verification" in out.narrative
    assert svc.face_review("analyst1", "ACC-9042")[0]["match"]["entry_id"] == "FACE-INV-0004"
    assert svc.face_review("analyst2", "ACC-9042") == []  # analyst2 is not assigned to this account
    plain = svc.draft("analyst1", "ACC-1001", "template")
    assert "biometric" not in plain.narrative.lower()


# ------------------------------------------------------------------ CNN embedder and consent rules
def test_factory_defaults_to_mock_and_rejects_unknown_names():
    from app.biometrics import get_embedder

    assert isinstance(get_embedder(), MockEmbedder)
    with pytest.raises(BiometricError, match="unknown"):
        get_embedder("somethingelse")


def test_cnn_embedder_explains_missing_packages():
    pytest.importorskip  # noqa: B018 - keep import style consistent
    try:
        import facenet_pytorch  # noqa: F401
        pytest.skip("facenet-pytorch is installed; the missing-package path is not testable here")
    except ImportError:
        pass
    from app.biometrics import CNNEmbedder

    with pytest.raises(BiometricError, match="requirements-cnn.txt"):
        CNNEmbedder()


def _consent_row(**over: str) -> dict[str, str]:
    base = _row(list_source="CONSENTED-VOLUNTEER", legal_basis="CONSENT:CONSENT-2026-001")
    base["retention_until"] = "2999-12-31"
    base.update(over)
    return base


def _write_inventory_with_retention(path: Path, rows: list[dict[str, str]]) -> None:
    cols = ["face_entry_id", "display_name", "category", "list_source", "legal_basis", "face_file",
            "linked_entity_id", "retention_until"]
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def test_consented_entries_need_a_consent_reference(tmp_path):
    faces = _copy_faces(tmp_path)
    inv = tmp_path / "inv.csv"
    _write_inventory_with_retention(inv, [_consent_row(legal_basis="trust me")])
    with pytest.raises(BiometricError, match="CONSENT:"):
        FaceScreener(inv, faces / "probes.csv", faces, allowed_list_sources={"CONSENTED-VOLUNTEER"})


def test_expired_consent_entries_are_not_loaded(tmp_path):
    faces = _copy_faces(tmp_path)
    inv = tmp_path / "inv.csv"
    _write_inventory_with_retention(inv, [
        _consent_row(face_entry_id="FACE-INV-0001"),
        _consent_row(face_entry_id="FACE-INV-0002", face_file="inventory/FACE-INV-0002.svg",
                     retention_until="2000-01-01"),
    ])
    s = FaceScreener(inv, faces / "probes.csv", faces, allowed_list_sources={"CONSENTED-VOLUNTEER"})
    assert list(s.entries) == ["FACE-INV-0001"] and s.expired == 1


def test_inventory_error_names_the_entry_without_leaking_content(tmp_path):
    faces = _copy_faces(tmp_path)
    (faces / "inventory" / "FACE-INV-0001.svg").write_bytes(b"not a synthetic face")
    inv = tmp_path / "inv.csv"
    _write_inventory(inv, [_row()])
    with pytest.raises(BiometricError, match="FACE-INV-0001"):
        FaceScreener(inv, faces / "probes.csv", faces)
