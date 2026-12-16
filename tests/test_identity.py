"""Identity check on name / address / government ID, the classifier and the photo check.

Synthetic data only. No LLM calls.
"""

from __future__ import annotations

import io

import pytest
from PIL import Image

from app.agents.identity_classifier import IdentityClassifier
from app.agents.identity_verifier import (
    FEATURES,
    FRAUD,
    GENUINE,
    IdentityInputError,
    Registry,
    check_photo,
    gid_valid,
    luhn_check_digit,
)
from app.guardrails.middleware import Principal
from app.service import InvestigationService, User
from tests.test_investigation import TEST_CARDS

AMARA = ("Amara Lindqvist-Osei", "14 Harrow Gate, Brackenview, R3K 2T9, CA", "GID-10000016")
LUCAS = ("Lucas Brenner", "219 Old Mill Road, Dunsford, DN2 6AB, GB", "GID-10004125")


@pytest.fixture(scope="module")
def service() -> InvestigationService:
    return InvestigationService(store_path=":memory:")


def _png(noisy: bool = True, size: tuple[int, int] = (400, 400)) -> bytes:
    image = Image.effect_noise(size, 64).convert("RGB") if noisy else Image.new("RGB", size, (120, 80, 200))
    buf = io.BytesIO()
    image.save(buf, "PNG")
    return buf.getvalue()


def _codes(result) -> set[str]:
    return {s.code for s in result.signals}


def _new_gid(digits: str = "1234567") -> str:
    return f"GID-{digits}{luhn_check_digit(digits)}"


# ---------------------------------------------------------------- ID format


def test_gid_check_digit():
    assert gid_valid("GID-10000016")
    assert not gid_valid("GID-10000017")
    assert not gid_valid("KYC-10000016")


def test_registry_has_only_three_fields():
    registry = Registry.from_csv("data/kyc_customers.csv")
    assert len(registry.records) == 12
    assert all(r.name and r.address and r.govt_id for r in registry.records)


# ---------------------------------------------------------------- classifier verdicts


def test_registry_customer_is_genuine(service):
    result = service.identity.verify(*AMARA)
    assert result.verdict == GENUINE
    assert result.fraud_probability < 0.5
    assert "GID_NAME_MATCH" in _codes(result)
    assert result.matched_record["govt_id"] == "GID-10000016"


def test_new_customer_with_valid_unregistered_id_is_genuine(service):
    result = service.identity.verify("Hugo Varga", "9 Mill Lane, Redhaven, RH 4410, GB", _new_gid())
    assert result.verdict == GENUINE
    assert "NEW_CUSTOMER" in _codes(result)


def test_id_registered_to_another_name_is_fraud(service):
    result = service.identity.verify("Velma Strand", *AMARA[1:])
    assert result.verdict == FRAUD
    assert "GID_NAME_MISMATCH" in _codes(result)


def test_same_name_and_address_under_new_id_is_fraud(service):
    result = service.identity.verify(LUCAS[0], LUCAS[1], _new_gid("7654321"))
    assert result.verdict == FRAUD
    assert "DUPLICATE_IDENTITY" in _codes(result)


def test_invalid_check_digit_is_fraud(service):
    result = service.identity.verify("Hugo Varga", "9 Mill Lane, Redhaven, RH 4410, GB", "GID-10000017")
    assert result.verdict == FRAUD
    assert "GID_INVALID" in _codes(result)


def test_placeholder_name_and_po_box_are_fraud(service):
    result = service.identity.verify("Test Test", "PO Box 1, xxxx", AMARA[2])
    assert result.verdict == FRAUD
    assert {"NAME_PLACEHOLDER", "ADDRESS_PLACEHOLDER"} <= _codes(result)


def test_result_explains_drivers_and_lists_candidates(service):
    result = service.identity.verify(*AMARA)
    assert result.candidates and result.candidates[0].govt_id == "GID-10000016"
    assert len(result.drivers) == 4
    assert all(f in FEATURES for f, _ in result.drivers)


# ---------------------------------------------------------------- classifier quality


def test_classifier_holdout_metrics_are_reasonable():
    registry = Registry.from_csv("data/kyc_customers.csv")
    clf = IdentityClassifier().fit(registry)
    assert clf.metrics["holdout_accuracy"] >= 0.9
    assert clf.metrics["holdout_fraud_recall"] >= 0.9


# ---------------------------------------------------------------- refusals


def test_card_number_in_govt_id_field_is_refused_and_not_echoed(service):
    with pytest.raises(IdentityInputError) as exc:
        service.identity.verify("Amara Lindqvist-Osei", "14 Harrow Gate", TEST_CARDS[0])
    assert TEST_CARDS[0] not in str(exc.value)


def test_government_id_keyword_in_name_is_refused(service):
    with pytest.raises(IdentityInputError):
        service.identity.verify("Amara Lindqvist passport", "14 Harrow Gate, Brackenview", AMARA[2])


def test_empty_fields_are_refused(service):
    with pytest.raises(IdentityInputError):
        service.identity.verify("", "14 Harrow Gate", AMARA[2])


# ---------------------------------------------------------------- photo check (separate tab)


def test_readable_photo_passes():
    result = check_photo(_png(noisy=True), {})
    assert {s.code for s in result.signals} == {"PHOTO_OK"}


def test_blank_photo_is_flagged():
    result = check_photo(_png(noisy=False), {})
    assert "PHOTO_BLANK" in {s.code for s in result.signals}


def test_same_photo_checked_twice_is_flagged():
    seen: dict[str, int] = {}
    photo = _png(noisy=True)
    check_photo(photo, seen)
    result = check_photo(photo, seen)
    assert "PHOTO_REUSED" in {s.code for s in result.signals}


def test_non_image_photo_is_refused():
    with pytest.raises(IdentityInputError):
        check_photo(b"not an image at all", {})


def test_photo_does_not_affect_identity_verdict(service):
    with_photo = service.identity.verify(*AMARA)
    assert with_photo.verdict == GENUINE
    assert not any(s.code.startswith("PHOTO") for s in with_photo.signals)


# ---------------------------------------------------------------- service policy


def test_policy_allows_investigators_and_officers_only(service):
    for uid in ("inv.test", "co.test"):
        service.users[uid] = User(uid, "investigator" if uid.startswith("inv") else "compliance_officer", "k")
    for uid in ("inv.test", "co.test"):
        principal = service.user(uid).principal
        assert service.verify_identity(principal, *AMARA).verdict == GENUINE
        assert service.check_photo(principal, _png()).signals[0].code in {"PHOTO_OK"}
    analyst = Principal("analyst.test", frozenset({"analyst"}))
    with pytest.raises(PermissionError):
        service.verify_identity(analyst, *AMARA)
    with pytest.raises(PermissionError):
        service.check_photo(analyst, _png())
