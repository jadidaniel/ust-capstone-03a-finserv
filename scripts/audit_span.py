#!/usr/bin/env python3
"""Claude Code PostToolUse hook: write one OpenTelemetry-style audit span per tool call.

Each span is one JSON line in logs/otel_spans.jsonl (override with AUDIT_SPAN_LOG), in the
OTLP/JSON shape. If OTEL_EXPORTER_OTLP_ENDPOINT is set, the span is also POSTed to
``<endpoint>/v1/traces`` (best effort, 2 second timeout).

Privacy: spans hold only the tool name, hashes, sizes, and counts of sensitive findings.
Tool input and output text are never stored. The hook never blocks anything and always
exits 0, so a logging problem cannot stop your work.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mask_pci_pii import scan_obj  # noqa: E402

SERVICE = os.environ.get("OTEL_SERVICE_NAME", "finserv-aml-assistant")


def _attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        v = {"boolValue": value}
    elif isinstance(value, int):
        v = {"intValue": str(value)}
    else:
        v = {"stringValue": str(value)}
    return {"key": key, "value": v}


def _sha(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def _chars(obj: Any) -> int:
    return len(json.dumps(obj, default=str))


def build_span(event: dict[str, Any], now_ns: int, start_ns: int | None) -> dict[str, Any]:
    tool_input = event.get("tool_input", {})
    tool_output = event.get("tool_response", event.get("tool_result", {}))
    out_findings = scan_obj(tool_output)
    is_error = tool_output.get("is_error") if isinstance(tool_output, dict) else None
    attrs = [
        _attr("tool.name", event.get("tool_name", "unknown")),
        _attr("tool.input.sha256", _sha(tool_input)),
        _attr("tool.input.chars", _chars(tool_input)),
        _attr("tool.output.chars", _chars(tool_output)),
        _attr("pii.in_output", bool(out_findings)),
        _attr("pii.output_kinds", ",".join(sorted(out_findings)) or "none"),
        _attr("session.id.sha256", hashlib.sha256(str(event.get("session_id", "")).encode()).hexdigest()[:16]),
        _attr("hook.event", event.get("hook_event_name", "PostToolUse")),
    ]
    if isinstance(is_error, bool):
        attrs.append(_attr("tool.error", is_error))
    trace_id = hashlib.sha256(str(event.get("session_id", "")).encode()).hexdigest()[:32]
    return {
        "traceId": trace_id,
        "spanId": secrets.token_hex(8),
        "name": f"tool.{event.get('tool_name', 'unknown')}",
        "kind": 1,
        "startTimeUnixNano": str(start_ns or now_ns),
        "endTimeUnixNano": str(now_ns),
        "attributes": attrs,
        "status": {"code": 2 if is_error is True else 1},
    }


def otlp_payload(span: dict[str, Any]) -> dict[str, Any]:
    return {"resourceSpans": [{
        "resource": {"attributes": [_attr("service.name", SERVICE)]},
        "scopeSpans": [{"scope": {"name": "finserv.claude.hooks"}, "spans": [span]}],
    }]}


def main() -> int:
    try:
        event = json.load(sys.stdin)
        now_ns = time.time_ns()
        start_ns = None
        tid = str(event.get("tool_use_id", ""))
        marker = ROOT / "logs" / ".span_start" / tid
        if tid and marker.is_file():
            try:
                start_ns = int(marker.read_text(encoding="utf-8"))
                marker.unlink()
            except (OSError, ValueError):
                pass
        payload = otlp_payload(build_span(event, now_ns, start_ns))

        log = Path(os.environ.get("AUDIT_SPAN_LOG") or ROOT / "logs" / "otel_spans.jsonl")
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, separators=(",", ":")) + "\n")

        endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").rstrip("/")
        if endpoint:
            req = urllib.request.Request(
                endpoint + "/v1/traces", data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"},
            )
            try:
                urllib.request.urlopen(req, timeout=2).close()  # noqa: S310
            except Exception:  # noqa: BLE001 - export is best effort
                pass
    except Exception as exc:  # noqa: BLE001
        print(f"audit span hook error: {type(exc).__name__}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
