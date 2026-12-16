"""Identity check on name, address and government ID.

Only three fields are matched: ``name``, ``address`` and ``govt_id``. The
registry (``data/kyc_customers.csv``) holds the same three columns.

Matching
    * **BM25** (Okapi) over name + address tokens finds the closest registry records.
    * **Character n-gram TF-IDF cosine** (a lightweight semantic-style similarity)
      compares addresses, tolerating abbreviations and typos.
    * **Regex / normalisation** checks the ID format and check digit and the
      shape of the name and address.

Prediction
    The feature vector from these matches is scored by a logistic-regression
    classifier (``app.agents.identity_classifier``) that returns FRAUD or GENUINE
    with a probability. The rule-based signals are shown as explanations only.

Sensitive data
    Government IDs are accepted only in the synthetic reference format
    ``GID-`` + 8 digits (7 digits + Luhn check digit). Anything that looks like a
    real identifier (SSN, Aadhaar, PAN, passport, licence, card number) is refused
    before processing and is never echoed, stored or logged. No LLM is called.
"""

from __future__ import annotations

import csv
import difflib
import hashlib
import io
import math
import re
import unicodedata
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

from app.masking import contains_unmasked_pan, mask_text

FRAUD, GENUINE = "FRAUD", "GENUINE"
MAX_NAME, MAX_ADDRESS, MAX_ID = 100, 200, 32
MAX_PHOTO_BYTES = 5 * 1024 * 1024
MIN_PHOTO_SIDE = 200

GID = re.compile(r"^GID-(\d{8})$")

FEATURES: tuple[str, ...] = (
    "gid_valid",  # 1 if format and check digit are valid
    "gid_issued",  # 1 if the ID is in the registry
    "gid_name_sim",  # name similarity to the registry record for this ID
    "gid_addr_sim",  # address similarity to the registry record for this ID
    "bm25_top",  # best BM25 score, normalised to 0..1
    "best_name_sim",  # best name similarity across the registry
    "best_addr_sim",  # best address similarity across the registry
    "dup_identity",  # 1 if name and address match a record under another ID
    "name_shape_ok",  # 1 if the name looks like given + family name
    "name_placeholder",  # 1 if the name is a placeholder or keyboard filler
    "addr_shape_ok",  # 1 if the address has a house number and a street
    "addr_placeholder",  # 1 if the address is a PO box or placeholder
    "name_tokens",  # number of name tokens, capped at 4, scaled to 0..1
)

# Shapes of real identifiers. Refused, never processed.
_REAL_ID_SHAPES = (
    re.compile(r"\b\d{3}[- ]?\d{2}[- ]?\d{4}\b"),  # SSN
    re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b"),  # Aadhaar
    re.compile(r"\b[A-Za-z]{5}\d{4}[A-Za-z]\b"),  # PAN
    re.compile(r"\b[A-Za-z]{1,2}\d{6,8}\b"),  # passport
    re.compile(r"\b[A-Za-z]{2}[- ]?\d{2}[- ]?\d{4}[- ]?\d{7}\b"),  # driving licence
    re.compile(r"(?i)\b(?:passport|licen[cs]e|aadhaar|ssn|social security)\b"),
)

_NAME_OK = re.compile(r"^[^\W\d_]+(?:[ .'\-][^\W\d_]+)*\.?$")
_REPEAT = re.compile(r"(.)\1{3,}")
_PLACEHOLDER = re.compile(
    r"(?i)\b(?:test|testing|fake|dummy|asdf+|qwerty|unknown|none|null|n/?a|xxx+|"
    r"john doe|jane doe|foo|bar|sample|anonymous)\b"
)
_PO_BOX = re.compile(r"(?i)\b(?:p\.?\s*o\.?\s*box|post office box|mail ?drop|c/o|care of)\b")
_STREET_WORD = re.compile(
    r"(?i)\b(?:street|st|road|rd|avenue|ave|lane|ln|drive|dr|boulevard|blvd|way|court|ct|"
    r"place|pl|square|sq|terrace|close|crescent|highway|hwy|nagar|marg|block|sector|"
    r"gate|mews|walk|parade|row|grove|rise|hill|park|green|view|field|mill|wharf|quay|"
    r"apartment|apt|suite|ste|floor|flat|unit|building|bldg|house|villa|plot)\b\.?"
)
_ABBREVIATIONS = {
    "st": "street", "rd": "road", "ave": "avenue", "av": "avenue", "ln": "lane",
    "dr": "drive", "blvd": "boulevard", "ct": "court", "pl": "place", "sq": "square",
    "hwy": "highway", "apt": "apartment", "ste": "suite", "bldg": "building",
    "fl": "floor", "n": "north", "s": "south", "e": "east", "w": "west",
}
_TITLES = {"mr", "mrs", "ms", "miss", "dr", "prof", "sir", "shri", "smt"}


class IdentityInputError(ValueError):
    """The submission cannot be processed. The message never contains the input."""


class Predictor(Protocol):
    def predict(self, features: dict[str, float]) -> tuple[str, float, list[tuple[str, float]]]: ...


# ---------------------------------------------------------------- text helpers


def _fold(text: str) -> str:
    text = unicodedata.normalize("NFKD", text or "")
    text = "".join(c for c in text if not unicodedata.combining(c)).lower()
    return " ".join(re.sub(r"[^a-z0-9 ]+", " ", text).split())


def name_tokens(name: str) -> list[str]:
    return [t for t in _fold(name).split() if t not in _TITLES]


def address_tokens(address: str) -> list[str]:
    return [_ABBREVIATIONS.get(t, t) for t in _fold(address).split()]


def name_similarity(a: str, b: str) -> float:
    """Fuzzy name match that ignores titles, accents and word order."""
    ta, tb = name_tokens(a), name_tokens(b)
    if not ta or not tb:
        return 0.0
    plain = difflib.SequenceMatcher(None, " ".join(ta), " ".join(tb)).ratio()
    ordered = difflib.SequenceMatcher(None, " ".join(sorted(ta)), " ".join(sorted(tb))).ratio()
    return max(plain, ordered)


def _trigrams(tokens: list[str]) -> Counter[str]:
    text = f"  {' '.join(tokens)}  "
    return Counter(text[i : i + 3] for i in range(len(text) - 2))


def luhn_check_digit(digits: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 0:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return str((10 - total % 10) % 10)


def gid_valid(govt_id: str) -> bool:
    match = GID.match(govt_id)
    return bool(match) and luhn_check_digit(match.group(1)[:7]) == match.group(1)[7]


def _looks_real(text: str) -> bool:
    return contains_unmasked_pan(text) or any(p.search(text) for p in _REAL_ID_SHAPES)


# ---------------------------------------------------------------- registry


@dataclass(frozen=True)
class Record:
    name: str
    address: str
    govt_id: str


@dataclass(frozen=True)
class Candidate:
    govt_id: str
    name: str
    address: str
    bm25: float
    name_similarity: float
    address_similarity: float


class Registry:
    """Name / address / govt ID records with BM25 and n-gram indexes."""

    K1, B = 1.5, 0.75

    def __init__(self, records: list[Record]) -> None:
        self.records = records
        self.by_gid = {r.govt_id: r for r in records}
        self._docs = [name_tokens(r.name) + address_tokens(r.address) for r in records]
        self._avg_len = sum(map(len, self._docs)) / max(len(self._docs), 1)
        n = max(len(self._docs), 1)
        df = Counter(t for doc in self._docs for t in set(doc))
        self._idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}
        grams = [_trigrams(address_tokens(r.address)) for r in records]
        gdf = Counter(g for doc in grams for g in doc)
        self._gram_idf = {g: math.log((1 + n) / (1 + c)) + 1 for g, c in gdf.items()}
        self._gram_default = math.log(1 + n) + 1

    @classmethod
    def from_csv(cls, path: str | Path) -> "Registry":
        with open(path, newline="", encoding="utf-8") as handle:
            rows = [
                Record((r["name"] or "").strip(), (r["address"] or "").strip(), (r["govt_id"] or "").strip())
                for r in csv.DictReader(handle)
            ]
        return cls(rows)

    def bm25(self, name: str, address: str, top_k: int = 5) -> list[tuple[int, float]]:
        query = name_tokens(name) + address_tokens(address)
        scores = []
        for i, doc in enumerate(self._docs):
            tf = Counter(doc)
            score = 0.0
            for term in set(query):
                if term not in tf:
                    continue
                norm = tf[term] + self.K1 * (1 - self.B + self.B * len(doc) / self._avg_len)
                score += self._idf.get(term, 0.0) * tf[term] * (self.K1 + 1) / norm
            if score > 0:
                scores.append((i, score))
        return sorted(scores, key=lambda s: -s[1])[:top_k]

    def _max_bm25(self, name: str, address: str) -> float:
        """Upper bound used to normalise BM25 scores to 0..1."""
        terms = set(name_tokens(name) + address_tokens(address))
        return sum(self._idf.get(t, 0.0) for t in terms) * (self.K1 + 1)

    def address_similarity(self, a: str, b: str) -> float:
        """Trigram TF-IDF cosine, or token containment when that is higher."""
        ta, tb = address_tokens(a), address_tokens(b)
        if not ta or not tb:
            return 0.0
        ga, gb = _trigrams(ta), _trigrams(tb)

        def weight(grams: Counter[str]) -> dict[str, float]:
            return {g: c * self._gram_idf.get(g, self._gram_default) for g, c in grams.items()}

        wa, wb = weight(ga), weight(gb)
        dot = sum(v * wb.get(g, 0.0) for g, v in wa.items())
        norm = math.sqrt(sum(v * v for v in wa.values())) * math.sqrt(sum(v * v for v in wb.values()))
        cosine = dot / norm if norm else 0.0
        sa, sb = set(ta), set(tb)
        smaller = min(len(sa), len(sb))
        containment = len(sa & sb) / smaller if smaller >= 3 else 0.0
        return max(cosine, containment)

    def features(self, name: str, address: str, govt_id: str) -> dict[str, float]:
        """Feature vector for one submission, in ``FEATURES`` order."""
        rec = self.by_gid.get(govt_id)
        hits = self.bm25(name, address)
        norm = self._max_bm25(name, address)
        top_bm25 = min(1.0, hits[0][1] / norm) if hits and norm else 0.0
        name_sims = [name_similarity(name, r.name) for r in self.records]
        addr_sims = [self.address_similarity(address, r.address) for r in self.records]
        dup = any(
            r.govt_id != govt_id and ns >= 0.85 and a_s >= 0.7
            for r, ns, a_s in zip(self.records, name_sims, addr_sims)
        )
        tokens = name_tokens(name)
        return {
            "gid_valid": float(gid_valid(govt_id)),
            "gid_issued": float(rec is not None),
            "gid_name_sim": name_similarity(name, rec.name) if rec else 0.0,
            "gid_addr_sim": self.address_similarity(address, rec.address) if rec else 0.0,
            "bm25_top": top_bm25,
            "best_name_sim": max(name_sims, default=0.0),
            "best_addr_sim": max(addr_sims, default=0.0),
            "dup_identity": float(dup),
            "name_shape_ok": float(len(tokens) >= 2 and bool(_NAME_OK.match(name.strip()))),
            "name_placeholder": float(bool(_PLACEHOLDER.search(name) or _REPEAT.search(name.lower()))),
            "addr_shape_ok": float(
                bool(re.search(r"\d", address) and _STREET_WORD.search(address))
                and len(address_tokens(address)) >= 3
                and not _PO_BOX.search(address)
            ),
            "addr_placeholder": float(
                bool(_PO_BOX.search(address) or _PLACEHOLDER.search(address) or _REPEAT.search(address.lower()))
            ),
            "name_tokens": min(len(tokens), 4) / 4,
        }

    def candidates(self, name: str, address: str, top_k: int = 3) -> list[Candidate]:
        out = []
        for index, score in self.bm25(name, address, top_k):
            rec = self.records[index]
            out.append(
                Candidate(
                    rec.govt_id,
                    rec.name,
                    rec.address,
                    round(score, 2),
                    round(name_similarity(name, rec.name), 2),
                    round(self.address_similarity(address, rec.address), 2),
                )
            )
        return out


# ---------------------------------------------------------------- results


@dataclass
class Signal:
    severity: str  # CRITICAL | HIGH | MEDIUM | OK
    code: str
    message: str


@dataclass
class IdentityResult:
    verdict: str
    fraud_probability: float
    name: str  # masked
    address: str  # masked
    govt_id: str
    features: dict[str, float]
    drivers: list[tuple[str, float]]  # (feature, contribution toward FRAUD)
    signals: list[Signal] = field(default_factory=list)
    candidates: list[Candidate] = field(default_factory=list)
    matched_record: dict[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PhotoResult:
    format: str
    width: int
    height: int
    sha256: str
    signals: list[Signal]
    tamper_verdict: str | None = None  # TAMPERED | GENUINE, from the CNN
    tamper_probability: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def explain(features: dict[str, float], registry: Registry, name: str, govt_id: str) -> list[Signal]:
    """Readable explanations of the features. They do not drive the verdict."""
    out: list[Signal] = []
    if not features["gid_valid"]:
        out.append(Signal("HIGH", "GID_INVALID", "ID is not a valid reference (format or check digit)."))
    if features["gid_issued"]:
        if features["gid_name_sim"] < 0.6:
            out.append(Signal("CRITICAL", "GID_NAME_MISMATCH",
                              f"ID belongs to a different name in the registry (similarity {features['gid_name_sim']:.2f})."))
        elif features["gid_name_sim"] < 0.85:
            out.append(Signal("MEDIUM", "GID_NAME_PARTIAL",
                              f"Name only partly matches the ID's record (similarity {features['gid_name_sim']:.2f})."))
        else:
            out.append(Signal("OK", "GID_NAME_MATCH",
                              f"Name matches the ID's record (similarity {features['gid_name_sim']:.2f})."))
        if features["gid_addr_sim"] < 0.5:
            out.append(Signal("MEDIUM", "GID_ADDR_MISMATCH",
                              f"Address differs from the ID's record (similarity {features['gid_addr_sim']:.2f})."))
        else:
            out.append(Signal("OK", "GID_ADDR_MATCH",
                              f"Address matches the ID's record (similarity {features['gid_addr_sim']:.2f})."))
    elif features["gid_valid"]:
        out.append(Signal("OK", "NEW_CUSTOMER", "Valid ID that is not yet in the registry (new customer)."))
    if features["dup_identity"]:
        out.append(Signal("HIGH", "DUPLICATE_IDENTITY",
                          "Same name and address are already registered under a different ID."))
    if features["name_placeholder"]:
        out.append(Signal("HIGH", "NAME_PLACEHOLDER", "Name looks like a placeholder or keyboard filler."))
    elif not features["name_shape_ok"]:
        out.append(Signal("MEDIUM", "NAME_SHAPE", "Name needs a given name and a family name, letters only."))
    if features["addr_placeholder"]:
        out.append(Signal("HIGH", "ADDRESS_PLACEHOLDER", "Address is a PO box or placeholder, not a residential address."))
    elif not features["addr_shape_ok"]:
        out.append(Signal("MEDIUM", "ADDRESS_SHAPE", "Address has no recognisable house number and street."))
    return out


# ---------------------------------------------------------------- photo


def check_photo(photo: bytes, seen: dict[str, int]) -> PhotoResult:
    """Format, quality and reuse checks on a photo. No face matching.

    ``seen`` maps SHA-256 digests to how many times that photo was checked
    in this process; it is updated in place.
    """
    if not photo:
        raise IdentityInputError("no photo supplied")
    if len(photo) > MAX_PHOTO_BYTES:
        raise IdentityInputError("photo is larger than 5 MB")
    try:
        from PIL import Image, ImageStat

        with Image.open(io.BytesIO(photo)) as image:
            fmt, (width, height) = image.format, image.size
            spread = ImageStat.Stat(image.convert("L").resize((64, 64))).stddev[0]
    except Exception:  # not an image, truncated, or a decompression bomb
        raise IdentityInputError("photo is not a readable JPEG or PNG image") from None
    if fmt not in {"JPEG", "PNG"}:
        raise IdentityInputError("photo is not a readable JPEG or PNG image")

    digest = hashlib.sha256(photo).hexdigest()
    prior = seen.get(digest, 0)
    seen[digest] = prior + 1
    signals: list[Signal] = []
    if min(width, height) < MIN_PHOTO_SIDE:
        signals.append(Signal("MEDIUM", "PHOTO_LOW_RES", f"Photo is too small ({width}x{height})."))
    if spread < 5:
        signals.append(Signal("HIGH", "PHOTO_BLANK", "Photo is blank or a single flat colour."))
    if prior:
        signals.append(Signal("HIGH", "PHOTO_REUSED",
                              f"This exact photo was already checked {prior} time(s) in this session."))
    if not signals:
        signals.append(Signal("OK", "PHOTO_OK", "Readable image, not seen before in this session."))
    return PhotoResult(fmt, width, height, digest[:12], signals)


# ---------------------------------------------------------------- verifier


class IdentityVerifier:
    def __init__(self, registry: Registry, classifier: Predictor) -> None:
        self.registry = registry
        self.classifier = classifier

    def verify(self, name: str, address: str, govt_id: str) -> IdentityResult:
        name = " ".join((name or "").split())
        address = " ".join((address or "").split())
        govt_id = (govt_id or "").strip().upper().replace(" ", "")
        if not name or not address or not govt_id:
            raise IdentityInputError("name, address and government ID are all required")
        if len(name) > MAX_NAME or len(address) > MAX_ADDRESS or len(govt_id) > MAX_ID:
            raise IdentityInputError("one of the fields is too long")
        if not GID.match(govt_id) and _looks_real(govt_id):
            raise IdentityInputError(
                "The ID looks like a real government or card number. It was not processed or "
                "stored. Use the synthetic reference format GID-12345678 instead."
            )
        if _looks_real(name) or contains_unmasked_pan(address) or any(
            p.search(address) for p in _REAL_ID_SHAPES[:3]
        ):
            raise IdentityInputError(
                "The name or address contains what looks like a real identifier. It was not "
                "processed or stored. Remove it and try again."
            )

        features = self.registry.features(name, address, govt_id)
        verdict, probability, drivers = self.classifier.predict(features)
        rec = self.registry.by_gid.get(govt_id)
        return IdentityResult(
            verdict=verdict,
            fraud_probability=round(probability, 3),
            name=mask_text(name),
            address=mask_text(address),
            govt_id=govt_id if GID.match(govt_id) else "(invalid format)",
            features={k: round(v, 3) for k, v in features.items()},
            drivers=drivers,
            signals=explain(features, self.registry, name, govt_id),
            candidates=self.registry.candidates(name, address),
            matched_record=(
                {"name": rec.name, "address": rec.address, "govt_id": rec.govt_id} if rec else None
            ),
        )
