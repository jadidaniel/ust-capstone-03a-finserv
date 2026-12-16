"""Control 24 (telemetry half): OpenTelemetry spans and Sigma-style security events.

* ``SpanExporter`` writes OTLP/JSON spans to a JSONL file and, if ``OTEL_EXPORTER_OTLP_ENDPOINT``
  is set, also posts them to ``<endpoint>/v1/traces`` (best effort, 2 second timeout).
* ``SiemLogger`` writes ECS-style events that Sigma rules can match (see docs/sigma_rules.yml).

Neither one records prompts, documents, or model output. Only IDs, control IDs, actions, hashes,
and counts are written. Failures here never block a request; the tamper-evident audit log
(``AuditLog`` in middleware.py) is the control that fails closed.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Mapping

SEVERITY = {"allow": 0, "redact": 1, "flag": 2, "block": 4}


def _attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        v: dict[str, Any] = {"boolValue": value}
    elif isinstance(value, int):
        v = {"intValue": str(value)}
    else:
        v = {"stringValue": str(value)}
    return {"key": key, "value": v}


class SpanExporter:
    def __init__(self, path: str | os.PathLike[str], service: str = "finserv-aml-assistant") -> None:
        self.path, self.service = Path(path), service
        self._lock = threading.Lock()

    def export(self, name: str, request_id: str, attrs: Mapping[str, Any], start_ns: int, end_ns: int, error: bool = False) -> None:
        span = {
            "traceId": hashlib.sha256(request_id.encode()).hexdigest()[:32], "spanId": secrets.token_hex(8),
            "name": name, "kind": 1, "startTimeUnixNano": str(start_ns), "endTimeUnixNano": str(end_ns),
            "attributes": [_attr(k, v) for k, v in attrs.items()], "status": {"code": 2 if error else 1},
        }
        payload = {"resourceSpans": [{"resource": {"attributes": [_attr("service.name", self.service)]},
                                      "scopeSpans": [{"scope": {"name": "finserv.guardrails"}, "spans": [span]}]}]}
        try:
            with self._lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(payload, separators=(",", ":")) + "\n")
            endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").rstrip("/")
            if endpoint:
                req = urllib.request.Request(endpoint + "/v1/traces", data=json.dumps(payload).encode(),
                                             headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=2).close()  # noqa: S310
        except Exception:  # noqa: BLE001 - telemetry must never break a request
            pass


class SiemLogger:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def emit(self, *, control_id: str, control_name: str, layer: str, action: str, request_id: str,
             user_id: str, tenant_id: str, detail: str = "") -> None:
        sev = SEVERITY.get(action, 0)
        if sev == 0:
            return
        event = {
            "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": {"kind": "alert" if sev >= 4 else "event", "category": ["intrusion_detection"],
                      "action": f"guardrail_{action}", "outcome": "failure" if action == "block" else "success",
                      "severity": sev},
            "rule": {"id": control_id, "name": control_name, "ruleset": f"guardrails.{layer}"},
            "user": {"id": user_id}, "organization": {"id": tenant_id},
            "labels": {"request_id": request_id}, "message": detail[:200],
        }
        try:
            with self._lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event, separators=(",", ":")) + "\n")
        except OSError:
            pass
