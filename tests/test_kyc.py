import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.agents.kyc_screen import HAMMING_MATCH, KYCScreener, dhash, hamming, norm_addr
from app.config import DATA_DIR
from app.guardrails.auth import PermissionDenied, Principal
from app.main import app

CO = Principal("co-001", "compliance_officer", "t", ("*",))
S = KYCScreener()


def rules(account, check=None):
    r = S.screen(CO, account)
    return {f.rule for f in r.findings if check is None or f.check == check}


# --- name screening --------------------------------------------------------------------------------
def test_name_screening_pep_with_dob_corroboration():
    r = S.screen(CO, "ACC-1204")
    assert r.name_screening.decision == "MATCH" and r.name_screening.entity_id == "PEP-005"
    assert r.name_screening.basis == "DOB corroborates" and "NAME_PEP_MATCH" in rules("ACC-1204", "NAME")


def test_name_screening_dob_mismatch_weakens_match():
    wrong = S.sanctions.screen_person("Tomasz Kowalczyk Aarden", "1999-01-01")
    right = S.sanctions.screen_person("Tomasz Kowalczyk Aarden", "1971-03-14")
    assert wrong.score < right.score and wrong.basis == "DOB differs"


def test_name_screening_alias_and_clean():
    assert S.sanctions.screen_person("Tomasz Kowalczyk", None).decision == "MATCH"   # alias
    assert rules("ACC-9042", "NAME") == set()


# --- address screening -------------------------------------------------------------------------------
def test_address_rules():
    assert "PO_BOX" in rules("ACC-9042", "ADDRESS")
    assert "HIGH_RISK_JURISDICTION" in rules("ACC-7731", "ADDRESS")
    a, b = rules("ACC-3108", "ADDRESS"), rules("ACC-1204", "ADDRESS")
    assert {"SHARED_ADDRESS", "REGISTERED_AGENT"} <= a and {"SHARED_ADDRESS", "REGISTERED_AGENT"} <= b
    assert rules("ACC-5520", "ADDRESS") == set()


def test_address_normalisation():
    assert norm_addr("100 Registry Row, Suite 1", "Wilmington", "US") == norm_addr("100 Registry Row Ste 1", "wilmington", "us")


# --- image screening -------------------------------------------------------------------------------
def test_image_rules():
    assert "DUPLICATE_IMAGE" in rules("ACC-9042", "IMAGE") and "DUPLICATE_IMAGE" in rules("ACC-7731", "IMAGE")
    assert "WATCHLIST_IMAGE_MATCH" in rules("ACC-3108", "IMAGE")
    assert "METADATA_TAMPER" in rules("ACC-5520", "IMAGE")
    assert "LOW_RESOLUTION" in rules("ACC-1204", "IMAGE")


def test_distinct_images_are_not_confused():
    imgs = sorted((DATA_DIR / "kyc_images").glob("*.jpg"))
    hashes = {p.name: dhash(Image.open(p)) for p in imgs}
    dups = [(a, b) for a in hashes for b in hashes if a < b and hamming(hashes[a], hashes[b]) <= HAMMING_MATCH]
    assert dups == [("cust7731_id.jpg", "cust9042_id.jpg")]  # only the intentional re-saved copy


def test_dhash_survives_resize_and_recompression():
    img = Image.open(DATA_DIR / "kyc_images" / "cust9042_id.jpg")
    assert hamming(dhash(img), dhash(img.resize((200, 125)))) <= HAMMING_MATCH


def test_image_path_traversal_is_blocked():
    h, meta = S._image("../../sanctions_list.csv")
    assert h is None and meta.get("unreadable")


# --- findings are LLM-safe ----------------------------------------------------------------------------
def test_findings_never_contain_street_or_name():
    for acc in ("ACC-9042", "ACC-7731", "ACC-3108", "ACC-1204"):
        r = S.screen(CO, acc)
        text = " ".join(f.detail for f in r.findings).lower()
        assert r.customer_name.lower() not in text and r.address.split(",")[0].lower() not in text


def test_missing_profile_is_a_finding_and_rebac_applies():
    assert S.screen(CO, "ACC-0000").findings[0].rule == "MISSING_KYC_PROFILE"
    with pytest.raises(PermissionDenied):
        S.screen(Principal("inv-001", "investigator", "x", ("ACC-9042",)), "ACC-5520")


# --- API ---------------------------------------------------------------------------------------------
client = TestClient(app)


def hdr(sub):
    return {"Authorization": "Bearer " + client.post("/api/v1/dev/token", json={"sub": sub}).json()["access_token"]}


def test_api_kyc_endpoint_and_rebac():
    ok = client.get("/api/v1/kyc/ACC-7731", headers=hdr("inv-001"))
    assert ok.status_code == 200 and ok.json()["overall"] == "ESCALATE"
    assert client.get("/api/v1/kyc/ACC-5520", headers=hdr("inv-001")).status_code == 403
    assert client.get("/api/v1/kyc/ACC-7731").status_code == 401


def test_kyc_included_in_sar_draft_and_narrative():
    d = client.post("/api/v1/investigate", headers=hdr("co-001"), json={"account_id": "ACC-3108", "days": 30}).json()
    assert d["kyc"]["overall"] == "ESCALATE" and d["groundedness"]["grounded"] is True
    assert "WATCHLIST_IMAGE_MATCH" in d["narrative"]["what"] and "CUST-3108" in d["narrative"]["who"]
    assert d["kyc"]["customer_name"] not in d["narrative"]["why"]
    assert d["requires_compliance_hitl"] is True
