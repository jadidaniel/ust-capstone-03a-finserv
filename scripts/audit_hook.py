"""Claude Code PostToolUse hook: append a redacted audit record (and OTel span when configured)."""
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import audit  # noqa: E402


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except Exception:
        return 0
    tool = event.get("tool_name", "?")
    digest = hashlib.sha256(json.dumps(event.get("tool_input", {}), sort_keys=True).encode()).hexdigest()[:16]
    with audit.span("claude_code.tool", tool=tool, input_sha=digest):
        audit.security_event("claude_code.tool_use", "info", tool=tool, input_sha=digest,
                             session=str(event.get("session_id", ""))[:12], at=time.strftime("%H:%M:%S"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
