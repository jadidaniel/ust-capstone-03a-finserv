"""Claude Code PreToolUse hook: block tool calls whose input contains PAN/IBAN/Aadhaar/SSN/secrets.
Reads the hook JSON on stdin. Exit 2 = block (message on stderr is shown to Claude). Never echoes the value."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.guardrails.pii_vault import PIIVault  # noqa: E402


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except Exception:
        return 0  # not a hook payload; do not block
    payload = json.dumps(event.get("tool_input", {}), ensure_ascii=False)
    res = PIIVault().redact(payload)
    if res.count:
        kinds = ", ".join(sorted({e["type"] for e in res.entities}))
        print(f"BLOCKED by mask_pci_pii hook: tool input contains {res.count} sensitive value(s) ({kinds}). "
              "Use masked tokens or synthetic placeholders such as {{SYNTH_PAN_1}} instead.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
