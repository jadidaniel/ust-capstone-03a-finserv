"""KYCScreenAgent — customer due-diligence screening on three axes:

1. NAME    — customer name (+aliases, DOB corroboration) vs the sanctions/PEP list
2. ADDRESS — PO box, high-risk jurisdiction, registered-agent/sanctioned address, shared address
3. IMAGE   — perceptual-hash (dHash) checks on ID/selfie images: watchlist match, duplicate use across
             customers (identity reuse), editing-software metadata, low resolution

Limits: this is NOT face recognition or document-forensics. It catches reused/known/edited images only.
Images are read from the server-side data folder (nothing is uploaded), and findings never contain the
street address or the customer's name, so they are safe to pass to the LLM.
"""
from __future__ import annotations

import csv
import re
from pathlib import Path

from PIL import Image

from .. import audit, config
from ..guardrails.auth import Principal, require_account_access
from ..schemas import KYCFinding, KYCResult
from .sanctions_screen import SanctionsScreener, _score

HAMMING_MATCH = 8            # <= 8 of 64 bits different  => same picture (survives resize/recompression)
MIN_IMAGE_WIDTH = 400
EDITORS = ("photoshop", "gimp", "canva", "pixlr", "paint.net", "lightroom", "affinity")
SEVERITY_POINTS = {"HIGH": 25, "MEDIUM": 12, "LOW": 4}
_ABBR = {"street": "st", "avenue": "ave", "road": "rd", "lane": "ln", "suite": "ste", "apartment": "apt",
         "drive": "dr", "boulevard": "blvd", "floor": "fl", "po box": "pobox", "p o box": "pobox", "p.o. box": "pobox"}
_PO_BOX = re.compile(r"\b(p\.?\s?o\.?\s?box|post office box|pobox)\b", re.I)


# --- image hashing ----------------------------------------------------------------------------------
def dhash(img: Image.Image, size: int = 8) -> str:
    g = img.convert("L").resize((size + 1, size), Image.LANCZOS)
    px = list(g.tobytes())
    bits = 0
    for r in range(size):
        for c in range(size):
            bits = (bits << 1) | int(px[r * (size + 1) + c] > px[r * (size + 1) + c + 1])
    return f"{bits:016x}"


def hamming(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


# --- address helpers ----------------------------------------------------------------------------------
def norm_addr(line: str, city: str, country: str) -> str:
    t = f"{line} {city} {country}".lower()
    for k, v in _ABBR.items():
        t = t.replace(k, v)
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]", " ", t)).strip()


def _read(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


class KYCScreener:
    def __init__(self, sanctions: SanctionsScreener | None = None, data_dir: Path | None = None) -> None:
        self.dir = Path(data_dir or config.DATA_DIR)
        self.sanctions = sanctions or SanctionsScreener()
        self.customers = _read(self.dir / "kyc_customers.csv")
        self.high_risk = {r["country"]: r["note"] for r in _read(self.dir / "high_risk_jurisdictions.csv")}
        self.risky_addresses = _read(self.dir / "risky_addresses.csv")
        self.image_watchlist = _read(self.dir / "image_watchlist.csv")
        for c in self.customers:
            c["_addr"] = norm_addr(c["address_line"], c["city"], c["country"])
        self._hashes: dict[str, str | None] = {}
        self._meta: dict[str, dict] = {}

    # ---- images ----------------------------------------------------------------------------------
    def _image(self, rel: str) -> tuple[str | None, dict]:
        if rel in self._hashes:
            return self._hashes[rel], self._meta[rel]
        root = (self.dir / "kyc_images").resolve()
        path = (root / rel).resolve()
        h, meta = None, {}
        if root in path.parents and path.exists():  # no path traversal out of the images folder
            try:
                with Image.open(path) as img:
                    img.load()
                    h = dhash(img)
                    meta = {"width": img.width, "software": str(img.getexif().get(0x0131, "") or "")}
            except Exception:
                h, meta = None, {"unreadable": True}
        else:
            meta = {"unreadable": True}
        self._hashes[rel], self._meta[rel] = h, meta
        return h, meta

    def _image_findings(self, cust: dict) -> tuple[list[KYCFinding], int]:
        out: list[KYCFinding] = []
        checked = 0
        for kind, col in (("ID document", "id_image"), ("selfie", "selfie_image")):
            rel = cust.get(col) or ""
            if not rel:
                continue
            h, meta = self._image(rel)
            checked += 1
            if h is None:
                out.append(KYCFinding(check="IMAGE", rule="UNREADABLE_IMAGE", severity="LOW",
                                      detail=f"{kind} image missing or unreadable."))
                continue
            for w in self.image_watchlist:
                d = hamming(h, w["dhash"])
                if d <= HAMMING_MATCH:
                    out.append(KYCFinding(check="IMAGE", rule="WATCHLIST_IMAGE_MATCH", severity="HIGH", score=float(64 - d),
                                          reference=w["watch_id"],
                                          detail=f"{kind} image matches watchlist image {w['watch_id']} (hamming distance {d}/64)."))
            for other in self.customers:
                if other["customer_id"] == cust["customer_id"]:
                    continue
                for ocol in ("id_image", "selfie_image"):
                    oh, _ = self._image(other.get(ocol) or "")
                    if oh and hamming(h, oh) <= HAMMING_MATCH:
                        out.append(KYCFinding(check="IMAGE", rule="DUPLICATE_IMAGE", severity="HIGH",
                                              score=float(64 - hamming(h, oh)), reference=other["customer_id"],
                                              detail=f"{kind} image is the same picture as an image on file for "
                                                     f"{other['customer_id']} (possible identity reuse)."))
            sw = meta.get("software", "")
            if any(e in sw.lower() for e in EDITORS):
                out.append(KYCFinding(check="IMAGE", rule="METADATA_TAMPER", severity="MEDIUM",
                                      detail=f"{kind} image metadata shows image-editing software ({sw})."))
            if meta.get("width", MIN_IMAGE_WIDTH) < MIN_IMAGE_WIDTH:
                out.append(KYCFinding(check="IMAGE", rule="LOW_RESOLUTION", severity="LOW",
                                      detail=f"{kind} image width {meta['width']}px is below the {MIN_IMAGE_WIDTH}px minimum."))
        seen, uniq = set(), []
        for f in out:  # symmetric duplicates (A vs B on both images) -> report once per rule/reference
            key = (f.rule, f.reference, f.detail.split(" image")[0])
            if key not in seen:
                seen.add(key)
                uniq.append(f)
        return uniq, checked

    # ---- address ---------------------------------------------------------------------------------
    def _address_findings(self, cust: dict) -> list[KYCFinding]:
        out: list[KYCFinding] = []
        full = f"{cust['address_line']} {cust['city']}"
        if _PO_BOX.search(full):
            out.append(KYCFinding(check="ADDRESS", rule="PO_BOX", severity="MEDIUM",
                                  detail="Residential address is a PO box (no physical location verifiable)."))
        if cust["country"] in self.high_risk:
            out.append(KYCFinding(check="ADDRESS", rule="HIGH_RISK_JURISDICTION", severity="HIGH",
                                  reference=cust["country"], detail=f"Address is in high-risk jurisdiction {cust['country']} "
                                                                     f"({self.high_risk[cust['country']]})."))
        for r in self.risky_addresses:
            if _score(cust["_addr"], norm_addr(r["address_line"], r["city"], r["country"])) >= 92:
                sev = "HIGH" if r["type"] == "SANCTIONED_ADDRESS" else "MEDIUM"
                out.append(KYCFinding(check="ADDRESS", rule=f"{r['type']}", severity=sev, reference=r["type"],
                                      detail=f"Address matches a known {r['type'].lower().replace('_', ' ')} ({r['note']})."))
        sharing = sorted(o["customer_id"] for o in self.customers
                         if o["customer_id"] != cust["customer_id"] and o["_addr"] == cust["_addr"])
        if sharing:
            out.append(KYCFinding(check="ADDRESS", rule="SHARED_ADDRESS", severity="MEDIUM", reference=",".join(sharing),
                                  detail=f"Same address registered to {len(sharing)} other customer(s): {', '.join(sharing)}."))
        return out

    # ---- orchestration ---------------------------------------------------------------------------------
    def screen(self, principal: Principal, account_id: str) -> KYCResult:
        require_account_access(principal, account_id)  # ReBAC / OBO
        cust = next((c for c in self.customers if c["account_id"] == account_id), None)
        with audit.span("agent.kyc_screen", account_id=account_id, obo_sub=principal.sub):
            if cust is None:
                f = KYCFinding(check="PROFILE", rule="MISSING_KYC_PROFILE", severity="MEDIUM",
                               detail="No KYC profile on file for this account.")
                return KYCResult(account_id=account_id, findings=[f], kyc_risk_score=12, overall="REVIEW")
            findings: list[KYCFinding] = []
            name_hit = self.sanctions.screen_person(cust["full_name"], cust.get("dob"))
            if name_hit.decision != "CLEAR":
                findings.append(KYCFinding(
                    check="NAME", rule=f"NAME_{'PEP' if name_hit.list_type == 'PEP' else 'SANCTION'}_{name_hit.decision}",
                    severity="HIGH" if name_hit.decision == "MATCH" else "MEDIUM", score=name_hit.score,
                    reference=name_hit.entity_id or "",
                    detail=f"Customer name vs {name_hit.list_type} entry {name_hit.entity_id}: score {name_hit.score}"
                           + (f" ({name_hit.basis})" if name_hit.basis else "") + "."))
            findings += self._address_findings(cust)
            img, n_img = self._image_findings(cust)
            findings += img
        score = min(100, sum(SEVERITY_POINTS[f.severity] for f in findings))
        overall = "ESCALATE" if any(f.severity == "HIGH" for f in findings) else "REVIEW" if findings else "CLEAR"
        return KYCResult(customer_id=cust["customer_id"], account_id=account_id, customer_name=cust["full_name"],
                         address=f"{cust['address_line']}, {cust['city']}, {cust['country']}", name_screening=name_hit,
                         findings=findings, images_checked=n_img, kyc_risk_score=score, overall=overall)
