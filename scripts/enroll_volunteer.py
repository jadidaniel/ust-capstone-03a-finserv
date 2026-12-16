"""Add one consenting volunteer's photo to the local, git-ignored face data.

    python scripts/enroll_volunteer.py --role inventory --id V01 --alias "Team member A" \
        --photo C:\\path\\photo.jpg --consent-ref CONSENT-2026-001 --retention-until 2026-12-31 --i-have-consent
    python scripts/enroll_volunteer.py --role probe --id V01 --account ACC-9042 \
        --photo C:\\path\\photo2.jpg --consent-ref CONSENT-2026-001 --i-have-consent

Files go under data/faces/real/ (ignored by git). Use these settings to run on them:
    FACE_EMBEDDER=cnn
    FACE_ROOT=data/faces/real
    FACE_INVENTORY_CSV=data/faces/real/inventory.csv
    FACE_LIST_SOURCES_ALLOWED=CONSENTED-VOLUNTEER
    FACE_MATCH_THRESHOLD=<value you chose with compare_faces.py>

Only enroll people who agreed in writing, for this demo only, and delete their files when it ends.
"""

from __future__ import annotations

import argparse
import csv
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REAL = ROOT / "data" / "faces" / "real"
INV_COLS = ["face_entry_id", "display_name", "category", "list_source", "legal_basis", "face_file",
            "linked_entity_id", "retention_until"]
PROBE_COLS = ["probe_id", "account_id", "face_file", "source", "captured_at"]


def _append(path: Path, cols: list[str], row: dict[str, str]) -> None:
    new = not path.exists()
    with path.open("a", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        if new:
            w.writeheader()
        w.writerow(row)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--role", choices=["inventory", "probe"], required=True)
    ap.add_argument("--id", required=True, help="volunteer code, for example V01")
    ap.add_argument("--alias", default="", help="inventory only: how the reviewer sees this person")
    ap.add_argument("--account", default="", help="probe only: the demo account the photo belongs to")
    ap.add_argument("--photo", required=True)
    ap.add_argument("--consent-ref", required=True, help="reference of the signed consent record")
    ap.add_argument("--retention-until", default="", help="YYYY-MM-DD; the entry stops being used after this date")
    ap.add_argument("--i-have-consent", action="store_true", help="confirm this person agreed")
    a = ap.parse_args()

    if not a.i_have_consent:
        print("Refused: add --i-have-consent only if this person agreed in writing.")
        return 1
    src = Path(a.photo)
    if not src.is_file():
        print("Refused: photo file not found.")
        return 1
    sub = "inventory" if a.role == "inventory" else "probes"
    (REAL / sub).mkdir(parents=True, exist_ok=True)
    rel = f"{sub}/{a.id}{src.suffix.lower()}"
    shutil.copyfile(src, REAL / rel)
    if a.role == "inventory":
        _append(REAL / "inventory.csv", INV_COLS, {
            "face_entry_id": f"FACE-INV-{a.id}", "display_name": a.alias or a.id, "category": "CONSENTED_VOLUNTEER",
            "list_source": "CONSENTED-VOLUNTEER", "legal_basis": f"CONSENT:{a.consent_ref}",
            "face_file": rel, "linked_entity_id": "", "retention_until": a.retention_until})
    else:
        if not a.account:
            print("Refused: a probe needs --account.")
            return 1
        _append(REAL / "probes.csv", PROBE_COLS, {
            "probe_id": f"PRB-{a.id}", "account_id": a.account, "face_file": rel,
            "source": "CONSENTED-VOLUNTEER", "captured_at": ""})
    print(f"enrolled {a.id} as {a.role} under data/faces/real/ (not tracked by git)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
