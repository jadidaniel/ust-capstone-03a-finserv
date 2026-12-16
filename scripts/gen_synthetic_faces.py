"""Generate the synthetic face demo data. Fictional identities and cartoon avatars only.

Run from the project root:  python scripts/gen_synthetic_faces.py

Creates (idempotent, deterministic):
  data/face_inventory.csv         20 fictional watchlist entries (list_source SYNTHETIC-TEST)
  data/faces/probes.csv           onboarding photos for demo accounts
  data/faces/inventory/*.svg      cartoon avatars, one per inventory entry
  data/faces/probes/*.svg         cartoon avatars for the probes

No real person, photograph or likeness is used. The avatars carry a marker the
mock embedder reads, so this data works in tests and demos without any face model.
"""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FACES = ROOT / "data" / "faces"

# (display name, category, linked sanctions entity or "")  - all fictional
PERSONAS = [
    ("Corvin Baskerlay", "FRAUD_WATCH", ""),
    ("Delphine Orrick-Vane", "FRAUD_WATCH", ""),
    ("Tobias Wrenfield", "FRAUD_WATCH", ""),
    ("Marguerite Halloway-Dunn", "FRAUD_WATCH", ""),
    ("Anselm Quillgrove", "WANTED_NOTICE", ""),
    ("Philippa Strand-Okoro", "WANTED_NOTICE", ""),
    ("Ignatius Prell", "PEP_WATCH", "SAN-0007"),
    ("Marisol Quenby-Ardent", "PEP_WATCH", "SAN-0008"),
    ("Osric Vantelle", "PEP_WATCH", "SAN-0009"),
    ("Leopold Fairweather-Nix", "FRAUD_WATCH", ""),
    ("Zenobia Kettleworth", "FRAUD_WATCH", ""),
    ("Cassius Moorhaven", "FRAUD_WATCH", ""),
    ("Odalys Pembridge", "WANTED_NOTICE", ""),
    ("Fitzgerald Aldermere", "FRAUD_WATCH", ""),
    ("Rosalind Thackeray-Bloom", "FRAUD_WATCH", ""),
    ("Bartholomew Ashgrove", "WANTED_NOTICE", ""),
    ("Genevieve Tarnwick", "FRAUD_WATCH", ""),
    ("Lucian Dovercourt", "FRAUD_WATCH", ""),
    ("Wilhelmina Strake", "WANTED_NOTICE", ""),
    ("Peregrine Hollowell", "FRAUD_WATCH", ""),
]

# probes: (probe_id, account_id, seed, noise)   noise 0.25 = same identity, 0.70 = different-looking photo
PROBES = [
    ("PRB-0001", "ACC-9042", "inv-0004", 0.25),   # same synthetic identity as FACE-INV-0004 -> flagged
    ("PRB-0002", "ACC-2205", "inv-0011", 0.30),   # same synthetic identity as FACE-INV-0011 -> flagged
    ("PRB-0003", "ACC-1001", "unlisted-a", 0.25),  # not in the inventory -> no match
    ("PRB-0004", "ACC-4478", "inv-0015", 0.70),   # poor-quality photo of FACE-INV-0015 -> below threshold
    ("PRB-0005", "ACC-3310", "unlisted-b", 0.25),  # not in the inventory -> no match
]


def _h(seed: str, n: int) -> int:
    return int.from_bytes(hashlib.sha256(f"{seed}:{n}".encode()).digest()[:4], "big")


def avatar_svg(seed: str, noise: float, label: str, bg_shift: int = 0) -> str:
    skin = ["#f3d3b8", "#e0ac86", "#c68863", "#8d5a3b", "#5d3a26"][_h(seed, 1) % 5]
    hair = ["#1d1a17", "#4a2f1b", "#a8742f", "#7a7a7a", "#8a2b1e"][_h(seed, 2) % 5]
    bg = ["#dfe9f3", "#eadff3", "#dff3e6", "#f3efdf", "#f3dfdf"][(_h(seed, 3) + bg_shift) % 5]
    eye_dx = 24 + _h(seed, 4) % 8
    eye_y = 88 + _h(seed, 5) % 6
    mouth_w = 20 + _h(seed, 6) % 22
    mouth_curve = 6 + _h(seed, 7) % 12
    face_rx = 52 + _h(seed, 8) % 10
    hair_h = 26 + _h(seed, 9) % 20
    marker = f"SYNTHFACE:{seed};noise={noise}" if noise > 0 else f"SYNTHFACE:{seed}"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 240" width="200" height="240">
<!-- {marker} -->
<rect width="200" height="240" fill="{bg}"/>
<ellipse cx="100" cy="112" rx="{face_rx}" ry="68" fill="{skin}"/>
<path d="M{100 - face_rx} 100 Q100 {100 - hair_h - 40} {100 + face_rx} 100 Q100 {96 - hair_h} {100 - face_rx} 100Z" fill="{hair}"/>
<circle cx="{100 - eye_dx}" cy="{eye_y}" r="5" fill="#222"/>
<circle cx="{100 + eye_dx}" cy="{eye_y}" r="5" fill="#222"/>
<path d="M{100 - mouth_w // 2} 140 Q100 {140 + mouth_curve} {100 + mouth_w // 2} 140" stroke="#7a2e2e" stroke-width="3" fill="none"/>
<text x="100" y="212" font-family="sans-serif" font-size="11" text-anchor="middle" fill="#444">SYNTHETIC - not a real person</text>
<text x="100" y="228" font-family="sans-serif" font-size="11" text-anchor="middle" fill="#444">{label}</text>
</svg>
"""


def main() -> None:
    (FACES / "inventory").mkdir(parents=True, exist_ok=True)
    (FACES / "probes").mkdir(parents=True, exist_ok=True)

    inv_rows = []
    for i, (name, cat, linked) in enumerate(PERSONAS, start=1):
        eid, seed = f"FACE-INV-{i:04d}", f"inv-{i:04d}"
        rel = f"inventory/{eid}.svg"
        (FACES / rel).write_text(avatar_svg(seed, 0.0, eid), encoding="utf-8")
        inv_rows.append([eid, name, cat, "SYNTHETIC-TEST", "SYNTHETIC-DEMO-NO-REAL-PERSONS", rel, linked])
    with (ROOT / "data" / "face_inventory.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["face_entry_id", "display_name", "category", "list_source", "legal_basis", "face_file",
                    "linked_entity_id"])
        w.writerows(inv_rows)

    probe_rows = []
    for pid, acct, seed, noise in PROBES:
        rel = f"probes/{pid}.svg"
        (FACES / rel).write_text(avatar_svg(seed, noise, pid, bg_shift=1), encoding="utf-8")
        probe_rows.append([pid, acct, rel, "KYC-ONBOARDING-SYNTHETIC", "2026-01-15"])
    with (FACES / "probes.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["probe_id", "account_id", "face_file", "source", "captured_at"])
        w.writerows(probe_rows)
    print(f"wrote {len(inv_rows)} inventory entries and {len(probe_rows)} probes under {FACES}")


if __name__ == "__main__":
    main()
