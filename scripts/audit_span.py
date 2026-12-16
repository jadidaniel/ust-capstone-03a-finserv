"""PostToolUse hook: append one audit record per tool call.

Records hold the time, session, tool name and outcome only. Tool inputs and
outputs are never written, so the audit log cannot leak PII or secrets.
The log path comes from AUDIT_LOG_PATH (default: audit_tool_calls.log in the
project root, which .gitignore already excludes).

This is a JSON-lines audit record, not an OpenTelemetry exporter; wiring OTel
spans to a SIEM is still open work.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0  # Auditing must never break the tool call itself.

    record = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "session_id": event.get("session_id"),
        "tool": event.get("tool_name"),
        "event": event.get("hook_event_name", "PostToolUse"),
    }
    log_path = Path(os.environ.get("AUDIT_LOG_PATH") or ROOT / "audit_tool_calls.log")
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
