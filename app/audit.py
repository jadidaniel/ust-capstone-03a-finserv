"""L6 / control 24: OpenTelemetry spans + Sigma-style security events to a JSONL SIEM feed.
Attribute values are PII-redacted before emission."""
from __future__ import annotations

import json
import os
import threading
import time
from contextlib import contextmanager

from . import config
from .guardrails.pii_vault import PIIVault

_lock = threading.Lock()
_tracer = None


def _init_otel():
    global _tracer
    if _tracer is not None:
        return _tracer
    try:
        from opentelemetry import trace

        endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
        if endpoint:
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor

            provider = TracerProvider(resource=Resource.create({"service.name": "aml-investigator"}))
            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint, insecure=True)))
            trace.set_tracer_provider(provider)
        _tracer = trace.get_tracer("aml-investigator")
    except Exception:  # pragma: no cover
        _tracer = False
    return _tracer


def _clean(attrs: dict) -> dict:
    v = PIIVault()
    return {k: (v.redact(x).text if isinstance(x, str) else x) for k, x in attrs.items()}


def security_event(name: str, severity: str = "info", **attrs) -> dict:
    """Sigma-style event: {ts, event, severity, ...attrs}. Written to logs/security_events.jsonl."""
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": name, "severity": severity,
           **_clean(attrs)}
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    with _lock, open(config.LOG_DIR / "security_events.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    return rec


@contextmanager
def span(name: str, **attrs):
    tracer = _init_otel()
    if tracer:
        with tracer.start_as_current_span(name) as sp:
            for k, v in _clean(attrs).items():
                sp.set_attribute(k, v if isinstance(v, (str, int, float, bool)) else str(v))
            yield sp
    else:  # pragma: no cover
        yield None
