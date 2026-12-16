"""Small CNN that flags tampered photos: screen re-captures, pasted or edited regions,
blank or flat images, and up-scaled low-resolution copies.

It judges the image, never the person. No face matching and no identity data is used.

Training uses synthetic ID-style images generated here with a fixed seed. Genuine
images are sharp with consistent sensor noise. Tampered images carry one of the
artifacts above. The model learns those artifacts, so its accuracy shows the
pipeline works on synthetic data, not on real submitted photos. Retrain on real,
consented, labelled data before any operational use.
"""

from __future__ import annotations

import io
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch
from PIL import Image, ImageFilter
from torch import nn

TAMPERED, GENUINE = "TAMPERED", "GENUINE"
SIZE = 96
SEED = 7
TAMPER_KINDS = ("screen_recapture", "pasted_patch", "edited_region", "flat_or_blank", "upscaled_low_res")
RESAMPLE_PROB = 0.7
DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "tamper_cnn.pt"


class TamperNet(nn.Module):
    def __init__(self) -> None:
        super().__init__()
        # Two input channels: the image and its high-pass residual (sensor-noise detail).
        self.features = nn.Sequential(
            nn.Conv2d(2, 16, 3, padding=1), nn.ReLU(), nn.MaxPool2d(2),
            nn.Conv2d(16, 32, 3, padding=1), nn.ReLU(), nn.MaxPool2d(2),
            nn.Conv2d(32, 64, 3, padding=1), nn.ReLU(), nn.MaxPool2d(2),
            nn.Conv2d(64, 64, 3, padding=1), nn.ReLU(),
            nn.AdaptiveAvgPool2d(1),
        )
        self.head = nn.Sequential(nn.Flatten(), nn.Linear(64, 32), nn.ReLU(), nn.Dropout(0.2), nn.Linear(32, 1))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        residual = x - nn.functional.avg_pool2d(x, 3, stride=1, padding=1)
        residual = residual / (residual.std(dim=(2, 3), keepdim=True) + 1e-6)
        return self.head(self.features(torch.cat([x, residual], dim=1))).squeeze(1)


# ---------------------------------------------------------------- synthetic images


def _card(rng: np.random.Generator) -> np.ndarray:
    """A sharp ID-card-like grey image with consistent sensor noise."""
    base = rng.uniform(190, 240)
    img = np.full((SIZE, SIZE), base, dtype=np.float32)
    img[:14, :] -= rng.uniform(40, 90)  # header band
    px, py = rng.integers(6, 14), rng.integers(22, 34)
    img[py : py + 34, px : px + 26] = rng.uniform(90, 150)  # photo box
    for row in range(44, 86, 7):  # text lines
        length = rng.integers(30, 70)
        start = rng.integers(36, 50)
        img[row : row + 3, start : start + length] = rng.uniform(40, 90)
    img += rng.normal(0, rng.uniform(2.0, 4.0), img.shape).astype(np.float32)
    return np.clip(img, 0, 255)


def _to_image(arr: np.ndarray) -> Image.Image:
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="L")


def _tamper(kind: str, rng: np.random.Generator, donor: np.ndarray) -> np.ndarray:
    if kind == "screen_recapture":
        xs, ys = np.meshgrid(np.arange(SIZE), np.arange(SIZE))
        fx, fy = rng.uniform(0.35, 0.7), rng.uniform(0.35, 0.7)
        moire = 1 + rng.uniform(0.08, 0.2) * (np.sin(xs * fx) * np.sin(ys * fy))
        out = _card(rng) * moire
        return np.asarray(_to_image(out).filter(ImageFilter.GaussianBlur(0.6)), dtype=np.float32)
    if kind == "pasted_patch":
        out = _card(rng)
        h, w = rng.integers(20, 40), rng.integers(20, 40)
        y, x = rng.integers(0, SIZE - h), rng.integers(0, SIZE - w)
        patch = donor[y : y + h, x : x + w] + rng.normal(0, 14, (h, w))  # noisier than the card
        out[y : y + h, x : x + w] = patch
        return out
    if kind == "edited_region":
        out = _card(rng)
        h, w = rng.integers(14, 30), rng.integers(14, 30)
        y, x = rng.integers(0, SIZE - h), rng.integers(0, SIZE - w)
        if rng.random() < 0.5:
            out[y : y + h, x : x + w] = rng.uniform(150, 230)
        else:
            blurred = _to_image(out).filter(ImageFilter.GaussianBlur(4))
            out[y : y + h, x : x + w] = np.asarray(blurred, dtype=np.float32)[y : y + h, x : x + w]
        return out
    if kind == "flat_or_blank":
        return np.full((SIZE, SIZE), rng.uniform(150, 240), dtype=np.float32) + rng.normal(0, 1.0, (SIZE, SIZE))
    if kind == "upscaled_low_res":
        small = _to_image(_card(rng)).resize((24, 24), Image.BILINEAR)
        return np.asarray(small.resize((SIZE, SIZE), Image.NEAREST), dtype=np.float32)
    raise ValueError(kind)


def _augment(arr: np.ndarray, rng: np.random.Generator) -> np.ndarray:
    """Apply the same real-world resampling and tone changes to both classes.

    Phones and scanners resample, so a genuine photo is often smoother than a native
    96 px image. Applying resampling to both classes stops it from being a cue.
    """
    img = _to_image(arr)
    if rng.random() < RESAMPLE_PROB:
        size = int(rng.integers(SIZE, 4 * SIZE + 1))
        img = img.resize((size, size), Image.BILINEAR).resize((SIZE, SIZE), Image.BILINEAR)
    out = np.asarray(img, dtype=np.float32)
    out = (out - out.mean()) * rng.uniform(0.8, 1.2) + out.mean() + rng.uniform(-20, 20)
    return np.clip(out, 0, 255)


def generate_dataset(n_genuine: int, n_tampered: int, seed: int = SEED) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    x, y = [], []
    for _ in range(n_genuine):
        x.append(_augment(_card(rng), rng))
        y.append(0.0)
    for i in range(n_tampered):
        kind = TAMPER_KINDS[i % len(TAMPER_KINDS)]
        x.append(_augment(_tamper(kind, rng, _card(rng)), rng))
        y.append(1.0)
    data = np.stack(x)[:, None] / 255.0
    labels = np.array(y, dtype=np.float32)
    order = rng.permutation(len(labels))
    return data[order].astype(np.float32), labels[order]


def preprocess(image_bytes: bytes) -> torch.Tensor:
    """Decode, convert to greyscale and resize to the model input."""
    with Image.open(io.BytesIO(image_bytes)) as image:
        grey = image.convert("L").resize((SIZE, SIZE), Image.BILINEAR)
    arr = np.asarray(grey, dtype=np.float32) / 255.0
    return torch.from_numpy(arr)[None, None]


# ---------------------------------------------------------------- detector


class TamperDetector:
    def __init__(self, model: TamperNet, metrics: dict[str, Any] | None = None) -> None:
        self.model = model.eval()
        self.metrics = metrics or {}

    @classmethod
    def train(
        cls, n_genuine: int = 600, n_tampered: int = 600, epochs: int = 12, seed: int = SEED
    ) -> "TamperDetector":
        torch.manual_seed(seed)
        x, y = generate_dataset(n_genuine, n_tampered, seed)
        split = int(0.8 * len(y))
        x_tr, y_tr = torch.from_numpy(x[:split]), torch.from_numpy(y[:split])
        x_te, y_te = torch.from_numpy(x[split:]), torch.from_numpy(y[split:])

        model = TamperNet()
        opt = torch.optim.Adam(model.parameters(), lr=1e-3)
        loss_fn = nn.BCEWithLogitsLoss()
        for _ in range(epochs):
            model.train()
            perm = torch.randperm(len(y_tr))
            for i in range(0, len(perm), 32):
                idx = perm[i : i + 32]
                opt.zero_grad()
                loss = loss_fn(model(x_tr[idx]), y_tr[idx])
                loss.backward()
                opt.step()

        model.eval()
        with torch.no_grad():
            pred = (torch.sigmoid(model(x_te)) >= 0.5).float()
        tp = float(((pred == 1) & (y_te == 1)).sum())
        fp = float(((pred == 1) & (y_te == 0)).sum())
        fn = float(((pred == 0) & (y_te == 1)).sum())
        metrics = {
            "samples": int(len(y)),
            "holdout_accuracy": round(float((pred == y_te).float().mean()), 3),
            "holdout_tamper_precision": round(tp / (tp + fp), 3) if tp + fp else 0.0,
            "holdout_tamper_recall": round(tp / (tp + fn), 3) if tp + fn else 0.0,
        }

        # Final model: retrain on every synthetic example with the same settings.
        torch.manual_seed(seed)
        final = TamperNet()
        opt = torch.optim.Adam(final.parameters(), lr=1e-3)
        xa, ya = torch.from_numpy(x), torch.from_numpy(y)
        for _ in range(epochs):
            final.train()
            perm = torch.randperm(len(ya))
            for i in range(0, len(perm), 32):
                idx = perm[i : i + 32]
                opt.zero_grad()
                loss_fn(final(xa[idx]), ya[idx]).backward()
                opt.step()
        return cls(final, metrics)

    @classmethod
    def load_or_train(cls, path: str | Path = DEFAULT_MODEL_PATH) -> "TamperDetector":
        path = Path(path)
        if path.exists():
            blob = torch.load(path, weights_only=True)
            model = TamperNet()
            model.load_state_dict(blob["state"])
            return cls(model, blob["metrics"])
        detector = cls.train()
        path.parent.mkdir(parents=True, exist_ok=True)
        torch.save({"state": detector.model.state_dict(), "metrics": detector.metrics}, path)
        return detector

    @torch.no_grad()
    def predict_bytes(self, image_bytes: bytes) -> tuple[str, float]:
        prob = float(torch.sigmoid(self.model(preprocess(image_bytes))).item())
        return (TAMPERED if prob >= 0.5 else GENUINE), round(prob, 3)
