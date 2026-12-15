"""Go-Live Gate: 24 controls + eval metrics + MCP pins -> APPROVE_DEPLOY / BLOCK_DEPLOY (exit 0 / 1).
Run with LLM_MODE=mock for a hermetic run:  LLM_MODE=mock python scripts/go_live_gate.py"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("LLM_MODE", "mock")

from app.evalgate import gate, run_eval  # noqa: E402
from app.guardrails.controls import verify_controls  # noqa: E402
from app.guardrails.sandbox import verify_mcp_config  # noqa: E402


def main() -> int:
    controls = verify_controls()
    failed = [f"control_{c['id']}" for c in controls if not c["passed"]]
    failed += [f"mcp:{p}" for p in verify_mcp_config()]
    metrics = run_eval()
    failed += gate(metrics)
    verdict = "APPROVE_DEPLOY" if not failed else "BLOCK_DEPLOY"
    print(json.dumps({"verdict": verdict, "controls_passed": f"{sum(c['passed'] for c in controls)}/24",
                      "failed": failed, "metrics": metrics}, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
