"""Print the similarity of two face photos, to help choose FACE_MATCH_THRESHOLD.

Use only photos of people who agreed to this (for example you and teammates).

    set FACE_EMBEDDER=cnn
    python scripts/compare_faces.py me_1.jpg me_2.jpg        # same person: expect a high score
    python scripts/compare_faces.py me_1.jpg friend_1.jpg    # different people: expect a lower score

Run several pairs. Pick a threshold above your highest different-people score and below your
typical same-person score. Nothing is stored and no image is shown or logged.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.biometrics import BiometricError, cosine, get_embedder  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    try:
        emb = get_embedder()
        a, b = (emb.embed(Path(p).read_bytes()) for p in argv[1:])
    except (BiometricError, OSError) as exc:
        print(f"error: {exc}")
        return 1
    print(f"similarity: {cosine(a, b):.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
