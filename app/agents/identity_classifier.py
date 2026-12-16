"""Logistic-regression classifier that predicts FRAUD or GENUINE from identity features.

Training data is synthetic and generated here from the registry, with a fixed
seed so results are reproducible. Two kinds of example are produced:

* GENUINE: registry customers resubmitted (clean or with typos and abbreviations),
  and new customers with a valid, unregistered ID.
* FRAUD: an ID registered to a different name, a duplicate identity under a new
  ID, an invalid check digit, placeholder names, PO-box addresses, an address
  that does not match the ID's record, and gibberish names.

The model learns the patterns this generator produces. Its accuracy on the
synthetic holdout shows the pipeline works, not how it would perform on real
customers. Real labelled data should replace the generator before any use.
"""

from __future__ import annotations

import random
import string
from dataclasses import dataclass
from typing import Any

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from app.agents.identity_verifier import FEATURES, FRAUD, GENUINE, Record, Registry, luhn_check_digit

SEED = 42
FIRST_NAMES = [
    "Amara", "Tomas", "Priya", "Lucas", "Hana", "Owen", "Velma", "Dorian", "Ines", "Caspian",
    "Sofia", "Mateo", "Leila", "Ravi", "Noor", "Elif", "Kenji", "Aisha", "Gabriel", "Mira",
    "Hugo", "Ada", "Felix", "Yara", "Ivan", "Chloe", "Samir", "Freya", "Diego", "Nadia",
]
LAST_NAMES = [
    "Lindqvist", "Reyes", "Nandakumar", "Brenner", "Okafor", "Castellanos", "Strand", "Kessler",
    "Moreau", "Rourke", "Ahrens", "Varga", "Haddad", "Iyer", "Sato", "Novak", "Quinn", "Duarte",
    "Mensah", "Larsen", "Fontaine", "Kowalski", "Mbeki", "Oduya", "Petrov", "Ruiz", "Shah", "Tanaka",
]
STREETS = [
    "Harbour Road", "Mill Lane", "Church Street", "Oak Avenue", "Station Road", "Park Drive",
    "Bridge Street", "Elm Court", "Hill Rise", "Meadow Way", "Garden Terrace", "King Street",
    "River Walk", "Forest Close", "Quarry Gate", "Lantern Row",
]
CITIES = [
    "Brackenview", "Port Corwen", "Maplewood", "Dunsford", "Ashbridge", "Lake Halden",
    "Oxmoor Bay", "Stonevale", "Verdelac", "Millbrook", "Redhaven", "Westport Cove",
]
COUNTRIES = ["US", "GB", "CA", "AU", "IE", "NZ", "FR", "DE"]
PLACEHOLDER_NAMES = ["Test User", "John Doe", "Jane Doe", "Fake Person", "Sample Customer", "Test Test"]
ABBREVIATE = {"Street": "St", "Road": "Rd", "Avenue": "Ave", "Drive": "Dr", "Lane": "Ln", "Court": "Ct"}


@dataclass
class Sample:
    features: dict[str, float]
    label: int  # 1 = FRAUD, 0 = GENUINE
    kind: str


class IdentityClassifier:
    """Scaled logistic regression over ``FEATURES``. ``predict`` returns (verdict, prob, drivers)."""

    def __init__(self) -> None:
        self.pipeline = make_pipeline(
            StandardScaler(), LogisticRegression(max_iter=1000, class_weight="balanced", random_state=SEED)
        )
        self.metrics: dict[str, float] = {}
        self.n_samples = 0

    # ------------------------------------------------------------ training

    def fit(self, registry: Registry, n_new_genuine: int = 150, n_per_fraud_kind: int = 22) -> "IdentityClassifier":
        samples = generate_samples(registry, n_new_genuine, n_per_fraud_kind, random.Random(SEED))
        self.n_samples = len(samples)
        x = np.array([[s.features[f] for f in FEATURES] for s in samples])
        y = np.array([s.label for s in samples])
        x_tr, x_te, y_tr, y_te = train_test_split(
            x, y, test_size=0.25, random_state=SEED, stratify=y
        )
        self.pipeline.fit(x_tr, y_tr)
        pred = self.pipeline.predict(x_te)
        self.metrics = {
            "holdout_accuracy": round(accuracy_score(y_te, pred), 3),
            "holdout_fraud_precision": round(precision_score(y_te, pred, zero_division=0), 3),
            "holdout_fraud_recall": round(recall_score(y_te, pred, zero_division=0), 3),
        }
        self.pipeline.fit(x, y)  # final model uses every synthetic example
        return self

    # ------------------------------------------------------------ prediction

    def predict(self, features: dict[str, float]) -> tuple[str, float, list[tuple[str, float]]]:
        row = np.array([[features[f] for f in FEATURES]])
        scaler, clf = self.pipeline.steps[0][1], self.pipeline.steps[1][1]
        prob_fraud = float(clf.predict_proba(scaler.transform(row))[0, 1])
        verdict = FRAUD if prob_fraud >= 0.5 else GENUINE
        contrib = clf.coef_[0] * scaler.transform(row)[0]  # + pushes toward FRAUD
        order = np.argsort(-np.abs(contrib))[:4]
        drivers = [(FEATURES[i], round(float(contrib[i]), 3)) for i in order]
        return verdict, prob_fraud, drivers

    def describe(self) -> dict[str, Any]:
        return {"samples": self.n_samples, **self.metrics}


# ---------------------------------------------------------------- synthetic data


def _name(rng: random.Random) -> str:
    last = rng.choice(LAST_NAMES)
    if rng.random() < 0.25:
        last += "-" + rng.choice(LAST_NAMES)
    return f"{rng.choice(FIRST_NAMES)} {last}"


def _address(rng: random.Random) -> str:
    postcode = "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(5))
    return (
        f"{rng.randint(1, 999)} {rng.choice(STREETS)}, {rng.choice(CITIES)}, "
        f"{postcode}, {rng.choice(COUNTRIES)}"
    )


def _valid_gid(rng: random.Random, used: set[str]) -> str:
    while True:
        digits = str(rng.randint(1_000_000, 9_999_999))
        gid = f"GID-{digits}{luhn_check_digit(digits)}"
        if gid not in used:
            return gid


def _noisy_name(name: str, rng: random.Random) -> str:
    parts = name.split()
    op = rng.choice(["lower", "swap", "typo", "same"])
    if op == "lower":
        return name.lower()
    if op == "swap" and len(parts) >= 2:
        return " ".join([parts[-1], *parts[:-1]])
    if op == "typo" and len(parts[-1]) > 3:
        word = parts[-1]
        i = rng.randint(1, len(word) - 2)
        parts[-1] = word[:i] + word[i + 1] + word[i] + word[i + 2 :]
        return " ".join(parts)
    return name


def _noisy_address(address: str, rng: random.Random) -> str:
    op = rng.choice(["abbrev", "lower", "no_postcode", "same"])
    if op == "abbrev":
        for full, short in ABBREVIATE.items():
            address = address.replace(full, short)
        return address
    if op == "lower":
        return address.lower()
    if op == "no_postcode":
        return ", ".join(address.split(", ")[:2] + address.split(", ")[-1:])
    return address


def generate_samples(registry: Registry, n_new: int, n_per_fraud: int, rng: random.Random) -> list[Sample]:
    records: list[Record] = registry.records
    used = set(registry.by_gid)
    samples: list[Sample] = []

    def add(name: str, address: str, gid: str, label: int, kind: str) -> None:
        samples.append(Sample(registry.features(name, address, gid), label, kind))

    # GENUINE: registry customers resubmitted, clean and with noise.
    for rec in records:
        for _ in range(3):
            add(rec.name, rec.address, rec.govt_id, 0, "resubmit_clean")
        for _ in range(3):
            add(_noisy_name(rec.name, rng), _noisy_address(rec.address, rng), rec.govt_id, 0, "resubmit_noisy")
    # GENUINE: new customers with a valid, unregistered ID.
    for _ in range(n_new):
        add(_name(rng), _address(rng), _valid_gid(rng, used), 0, "new_customer")

    # FRAUD: each pattern, n_per_fraud examples.
    for _ in range(n_per_fraud):
        rec = rng.choice(records)
        other = rng.choice([r for r in records if r.govt_id != rec.govt_id])
        add(other.name, rec.address, rec.govt_id, 1, "id_name_mismatch")
    for _ in range(n_per_fraud):
        rec = rng.choice(records)
        add(rec.name, rec.address, _valid_gid(rng, used), 1, "duplicate_identity")
    for _ in range(n_per_fraud):
        digits = str(rng.randint(1_000_000, 9_999_999))
        wrong = str((int(luhn_check_digit(digits)) + rng.randint(1, 9)) % 10)
        add(_name(rng), _address(rng), f"GID-{digits}{wrong}", 1, "bad_checksum")
    for _ in range(n_per_fraud):
        add(rng.choice(PLACEHOLDER_NAMES), _address(rng), _valid_gid(rng, used), 1, "placeholder_name")
    for _ in range(n_per_fraud):
        po = f"PO Box {rng.randint(100, 9999)}, {rng.choice(CITIES)}, {rng.choice(COUNTRIES)}"
        add(_name(rng), po, _valid_gid(rng, used), 1, "po_box")
    for _ in range(n_per_fraud):
        rec = rng.choice(records)
        add(rec.name, _address(rng), rec.govt_id, 1, "address_mismatch")
    for _ in range(n_per_fraud):
        gib = "".join(rng.choice("bcdfghjklmnpqrstvwxz") for _ in range(6))
        add(f"{gib.title()} {rng.randint(1, 99)}", _address(rng), _valid_gid(rng, used), 1, "gibberish_name")

    rng.shuffle(samples)
    return samples
