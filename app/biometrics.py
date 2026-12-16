"""Face-match screening against a watchlist inventory (possible matches only).

DESIGN RULES (read before changing)
- A match is a lead for a human, never an identification. Every result carries
  ``status="UNVERIFIED"`` and ``requires_human_verification=True``.
- A face match never changes the account risk score. It is reported next to the
  alerts and quoted in the SAR draft with a fixed caveat.
- The inventory is refused unless every row names its ``list_source`` and a
  ``legal_basis``, and the source is in the allowlist (``FACE_LIST_SOURCES_ALLOWED``,
  default ``SYNTHETIC-TEST``). Putting real people in the list needs a conscious,
  documented configuration change and a lawful basis (consent or statute, and
  compliance with the applicable data-protection law).
- Embeddings and images stay in memory. Results, logs and case files carry IDs and a
  rounded similarity only, never an embedding, image bytes or a file path.
- Face files are read only from inside the configured face directory.
- This repository ships synthetic placeholder faces only. ``MockEmbedder`` understands
  those files and nothing else; a real model plugs in by implementing ``FaceEmbedder``.
"""

from __future__ import annotations

import csv
import hashlib
import math
import os
import io
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Protocol, Sequence

DIMS = 64
DEFAULT_THRESHOLD = 0.90
DEFAULT_ALLOWED_SOURCES = "SYNTHETIC-TEST"
INVENTORY_COLUMNS = ("face_entry_id", "display_name", "category", "list_source", "legal_basis",
                     "face_file", "linked_entity_id")
PROBE_COLUMNS = ("probe_id", "account_id", "face_file", "source", "captured_at")
_SYNTH_RE = re.compile(rb"SYNTHFACE:([A-Za-z0-9_-]+)(?:;noise=([0-9.]+))?")


class BiometricError(Exception):
    """Configuration or data problem. Messages never contain image bytes."""


class FaceEmbedder(Protocol):
    def embed(self, image: bytes) -> list[float]:
        """Return an embedding for one face image."""


def _unit(vec: Sequence[float]) -> list[float]:
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def _hash_vector(data: bytes) -> list[float]:
    raw = hashlib.shake_256(data).digest(DIMS * 2)
    return _unit([(int.from_bytes(raw[i * 2:i * 2 + 2], "big") / 32767.5) - 1.0 for i in range(DIMS)])


def cosine(a: Sequence[float], b: Sequence[float]) -> float:
    return sum(x * y for x, y in zip(a, b))  # inputs are unit vectors


class MockEmbedder:
    """Embeds the synthetic placeholder faces made by ``scripts/gen_synthetic_faces.py``.

    A file embeds an identity ``seed`` plus image-specific noise. Two photos of the same
    synthetic identity land close together; different identities land far apart.
    It cannot read a real photograph and raises ``BiometricError`` for one.
    """

    def embed(self, image: bytes) -> list[float]:
        m = _SYNTH_RE.search(image)
        if not m:
            raise BiometricError("not a synthetic placeholder face; plug in a real FaceEmbedder for real images")
        seed = m.group(1)
        noise = float(m.group(2) or 0.0)
        base = _hash_vector(b"identity:" + seed)
        if noise <= 0:
            return base
        jitter = _hash_vector(b"image:" + image)
        return _unit([b + noise * j for b, j in zip(base, jitter)])


class CNNEmbedder:
    """FaceNet (InceptionResnetV1, VGGFace2 weights) with MTCNN face detection, via facenet-pytorch.

    Needs the optional packages in requirements-cnn.txt. The pretrained weights download on
    first use, so that step needs internet access. Use it only on faces you have a lawful
    basis to process (for example volunteers who gave documented consent).
    """

    def __init__(self, device: str = "cpu") -> None:
        try:
            import torch
            from facenet_pytorch import MTCNN, InceptionResnetV1
            from PIL import Image
        except ImportError as exc:
            raise BiometricError(
                "The CNN embedder needs facenet-pytorch, torch and pillow. "
                "Install them with: pip install -r requirements-cnn.txt"
            ) from exc
        self._torch, self._image_cls = torch, Image
        self._detector = MTCNN(image_size=160, margin=20, keep_all=False, device=device)
        self._model = InceptionResnetV1(pretrained="vggface2").eval().to(device)
        self._device = device

    def embed(self, image: bytes) -> list[float]:
        try:
            img = self._image_cls.open(io.BytesIO(image)).convert("RGB")
        except Exception as exc:  # unreadable or unsupported image
            raise BiometricError("image could not be read") from exc
        face = self._detector(img)  # tensor 3x160x160 or None
        if face is None:
            raise BiometricError("no face detected in the image")
        with self._torch.no_grad():
            vec = self._model(face.unsqueeze(0).to(self._device))[0].cpu().tolist()
        return _unit(vec)


def get_embedder(name: str | None = None) -> FaceEmbedder:
    """FACE_EMBEDDER=mock (default, synthetic faces only) or cnn (real model)."""
    choice = (name or os.environ.get("FACE_EMBEDDER", "mock")).strip().lower()
    if choice == "mock":
        return MockEmbedder()
    if choice == "cnn":
        return CNNEmbedder()
    raise BiometricError(f"unknown FACE_EMBEDDER '{choice}' (use 'mock' or 'cnn')")


CONSENT_SOURCE = "CONSENTED-VOLUNTEER"


@dataclass(frozen=True)
class InventoryEntry:
    entry_id: str
    display_name: str  # shown to the reviewing officer only, never put in a case file or prompt
    category: str
    list_source: str
    legal_basis: str
    linked_entity_id: str
    face_file: str


def _safe_path(root: Path, rel: str) -> Path:
    root = root.resolve()
    p = (root / rel).resolve()
    if root != p and root not in p.parents:
        raise BiometricError("face file path escapes the face directory")
    return p


def allowed_sources() -> set[str]:
    raw = os.environ.get("FACE_LIST_SOURCES_ALLOWED", DEFAULT_ALLOWED_SOURCES)
    return {s.strip() for s in raw.split(",") if s.strip()}


class FaceScreener:
    def __init__(
        self,
        inventory_csv: str | Path,
        probes_csv: str | Path,
        face_root: str | Path,
        *,
        embedder: FaceEmbedder | None = None,
        threshold: float | None = None,
        allowed_list_sources: set[str] | None = None,
    ) -> None:
        self.face_root = Path(face_root)
        self.embedder: FaceEmbedder = embedder or get_embedder()
        self.expired = 0  # consent entries skipped because their retention date has passed
        env_t = os.environ.get("FACE_MATCH_THRESHOLD")
        self.threshold = float(threshold if threshold is not None else (env_t or DEFAULT_THRESHOLD))
        if not 0.5 <= self.threshold <= 1.0:
            raise BiometricError("threshold must be between 0.5 and 1.0")
        self._allowed = allowed_list_sources if allowed_list_sources is not None else allowed_sources()
        self.entries: dict[str, InventoryEntry] = {}
        self._vectors: dict[str, list[float]] = {}
        self._probes: list[dict[str, str]] = []
        self._load_inventory(Path(inventory_csv))
        self._load_probes(Path(probes_csv))

    # ------------------------------------------------------------------ loading
    def _read_image(self, rel: str) -> bytes:
        return _safe_path(self.face_root, rel).read_bytes()

    def _load_inventory(self, path: Path) -> None:
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            missing = [c for c in INVENTORY_COLUMNS if c not in (reader.fieldnames or [])]
            if missing:
                raise BiometricError(f"face inventory is missing columns: {missing}")
            for r in reader:
                eid = r["face_entry_id"].strip()
                if not r["legal_basis"].strip() or not r["list_source"].strip():
                    raise BiometricError(f"{eid}: every entry needs list_source and legal_basis")
                if r["list_source"].strip() not in self._allowed:
                    raise BiometricError(
                        f"{eid}: list_source '{r['list_source'].strip()}' is not allowed. "
                        "Set FACE_LIST_SOURCES_ALLOWED only after the legal basis is documented."
                    )
                if r["list_source"].strip() == CONSENT_SOURCE:
                    if not r["legal_basis"].strip().startswith("CONSENT:"):
                        raise BiometricError(f"{eid}: consented entries need legal_basis 'CONSENT:<consent reference>'")
                    keep = (r.get("retention_until") or "").strip()
                    if keep and date.fromisoformat(keep) < date.today():
                        self.expired += 1  # consent window is over: not used, not loaded
                        continue
                entry = InventoryEntry(eid, r["display_name"].strip(), r["category"].strip(),
                                       r["list_source"].strip(), r["legal_basis"].strip(),
                                       r["linked_entity_id"].strip(), r["face_file"].strip())
                self.entries[eid] = entry
                try:
                    self._vectors[eid] = self.embedder.embed(self._read_image(entry.face_file))
                except BiometricError as exc:
                    raise BiometricError(f"{eid}: {exc}") from exc

    def _load_probes(self, path: Path) -> None:
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            missing = [c for c in PROBE_COLUMNS if c not in (reader.fieldnames or [])]
            if missing:
                raise BiometricError(f"probe file is missing columns: {missing}")
            self._probes = [{k: (v or "").strip() for k, v in r.items()} for r in reader]

    # ------------------------------------------------------------------ matching
    def match_image(self, image: bytes) -> list[tuple[str, float]]:
        """All inventory entries at or above the threshold, best first."""
        probe = self.embedder.embed(image)
        scored = [(eid, cosine(probe, vec)) for eid, vec in self._vectors.items()]
        return sorted([s for s in scored if s[1] >= self.threshold], key=lambda s: (-s[1], s[0]))

    def screen_account(self, account_id: str, top_k: int = 3) -> list[dict[str, Any]]:
        """Possible matches for the account's onboarding photo(s). IDs and similarity only."""
        out: list[dict[str, Any]] = []
        for p in self._probes:
            if p["account_id"] != account_id:
                continue
            try:
                hits = self.match_image(self._read_image(p["face_file"]))
            except (BiometricError, OSError):
                continue  # an unreadable or unsupported probe is skipped, never guessed
            for eid, sim in hits[:top_k]:
                e = self.entries[eid]
                out.append({
                    "match_id": f"FACE-MATCH-{p['probe_id']}-{eid}",
                    "probe_id": p["probe_id"], "account_id": account_id,
                    "entry_id": eid, "category": e.category, "list_source": e.list_source,
                    "linked_entity_id": e.linked_entity_id,
                    "similarity": round(sim, 2),
                    "status": "UNVERIFIED", "requires_human_verification": True,
                })
        return sorted(out, key=lambda m: (-m["similarity"], m["match_id"]))

    # ------------------------------------------------------------------ officer review helpers
    def probe_ids(self, account_id: str) -> list[str]:
        return [p["probe_id"] for p in self._probes if p["account_id"] == account_id]

    def image_for_review(self, kind: str, ident: str) -> bytes | None:
        """Bytes of one face file for the officer review screen. kind: 'probe' or 'entry'."""
        try:
            if kind == "entry" and ident in self.entries:
                return self._read_image(self.entries[ident].face_file)
            if kind == "probe":
                for p in self._probes:
                    if p["probe_id"] == ident:
                        return self._read_image(p["face_file"])
        except (BiometricError, OSError):
            return None
        return None

    def entry_label(self, entry_id: str) -> str:
        e = self.entries.get(entry_id)
        return f"{e.display_name} ({e.category}, {e.list_source})" if e else entry_id
