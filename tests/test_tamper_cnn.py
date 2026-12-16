"""Tamper CNN tests. Synthetic images only; no LLM calls and no real photos."""

from __future__ import annotations

import io

import numpy as np
import pytest
import torch
from PIL import Image

from app.agents.tamper_cnn import GENUINE, SIZE, TAMPER_KINDS, TAMPERED, TamperDetector, TamperNet, generate_dataset
from app.guardrails.middleware import Principal
from app.service import InvestigationService, User


def _png(arr: np.ndarray) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(arr.astype(np.uint8), mode="L").save(buf, "PNG")
    return buf.getvalue()


@pytest.fixture(scope="module")
def small_detector() -> TamperDetector:
    return TamperDetector.train(n_genuine=120, n_tampered=120, epochs=3)


def test_dataset_has_both_classes_and_expected_shape():
    x, y = generate_dataset(40, 40)
    assert x.shape == (80, 1, SIZE, SIZE)
    assert set(np.unique(y)) == {0.0, 1.0}
    assert int(y.sum()) == 40


def test_every_tamper_kind_is_generated():
    x, y = generate_dataset(0, len(TAMPER_KINDS) * 4)
    assert len(y) == len(TAMPER_KINDS) * 4 and y.sum() == len(y)


def test_model_outputs_one_logit_per_image():
    out = TamperNet()(torch.zeros(3, 1, SIZE, SIZE))
    assert out.shape == (3,)


def test_small_training_run_reports_metrics(small_detector):
    m = small_detector.metrics
    assert {"holdout_accuracy", "holdout_tamper_precision", "holdout_tamper_recall"} <= set(m)
    assert 0.0 <= m["holdout_accuracy"] <= 1.0


def test_predict_returns_verdict_and_probability(small_detector):
    verdict, prob = small_detector.predict_bytes(_png(np.full((120, 120), 200)))
    assert verdict in {TAMPERED, GENUINE}
    assert 0.0 <= prob <= 1.0


def test_load_or_train_round_trips_weights(tmp_path, small_detector):
    path = tmp_path / "m.pt"
    torch.save({"state": small_detector.model.state_dict(), "metrics": small_detector.metrics}, path)
    loaded = TamperDetector.load_or_train(path)
    assert loaded.metrics == small_detector.metrics
    img = _png(np.full((120, 120), 180))
    assert loaded.predict_bytes(img) == small_detector.predict_bytes(img)


def test_service_photo_check_includes_cnn_verdict():
    service = InvestigationService(store_path=":memory:")
    service.users["inv.test"] = User("inv.test", "investigator", "k")
    principal = Principal("inv.test", frozenset({"investigator"}))
    rng = np.random.default_rng(3)
    photo = _png(rng.normal(128, 3, (300, 300)).clip(0, 255))
    result = service.check_photo(principal, photo)
    assert result.tamper_verdict in {TAMPERED, GENUINE}
    assert result.tamper_probability is not None
    if result.tamper_verdict == TAMPERED:
        assert "PHOTO_TAMPER_CNN" in {s.code for s in result.signals}
