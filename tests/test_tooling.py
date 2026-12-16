"""Tests for the Claude Code tooling: MCP pins, PII hook and audit hook.

The hooks run as subprocesses with the same JSON event Claude Code sends.
Fixtures are assembled at runtime (the same convention as the other tests),
so the PII hook does not block this file itself.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PII_HOOK = ROOT / "scripts" / "mask_pci_pii.py"
AUDIT_HOOK = ROOT / "scripts" / "audit_span.py"

# Public ISO 13616 example IBAN and the published test card number, joined at runtime.
VALID_IBAN = "".join(["GB82", " WEST", " 1234", " 5698", " 7654", " 32"])
TEST_CARD = " ".join(["4111", "1111", "1111", "1111"])


def _run(script: Path, event: dict | str, env: dict | None = None) -> subprocess.CompletedProcess:
    payload = event if isinstance(event, str) else json.dumps(event)
    return subprocess.run(
        [sys.executable, str(script)],
        input=payload,
        capture_output=True,
        text=True,
        env={**os.environ, **(env or {})},
        timeout=60,
    )


def test_mcp_duckdb_pin_matches_installed_package():
    pins = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))
    pin = pins["mcpServers"]["ledger_db"]["_pin"]
    assert metadata.version(pin["package"]) == pin["version"]


def test_pii_hook_blocks_unmasked_iban():
    result = _run(PII_HOOK, {"tool_name": "Bash", "tool_input": {"command": f"echo {VALID_IBAN}"}})
    assert result.returncode == 2
    assert "IBAN" in result.stderr
    assert "GB82" not in result.stderr  # the value itself is never echoed


def test_pii_hook_blocks_luhn_valid_card():
    result = _run(PII_HOOK, {"tool_name": "Write", "tool_input": {"content": TEST_CARD}})
    assert result.returncode == 2
    assert "CARD" in result.stderr


def test_pii_hook_allows_masked_text():
    result = _run(PII_HOOK, {"tool_name": "Write", "tool_input": {"content": "card ending **** **** **** 1111"}})
    assert result.returncode == 0


def test_pii_hook_does_not_flag_pinned_npm_spec():
    spec = "@modelcontextprotocol/server-filesystem@2.4.3"
    result = _run(PII_HOOK, {"tool_name": "Bash", "tool_input": {"command": f"npx -y {spec}"}})
    assert result.returncode == 0


def test_pii_hook_fails_closed_on_bad_json():
    result = _run(PII_HOOK, "not json")
    assert result.returncode == 2


def test_audit_hook_writes_metadata_only(tmp_path):
    log = tmp_path / "audit.log"
    event = {
        "session_id": "s1",
        "tool_name": "Bash",
        "hook_event_name": "PostToolUse",
        "tool_input": {"command": f"echo {VALID_IBAN}"},
    }
    result = _run(AUDIT_HOOK, event, env={"AUDIT_LOG_PATH": str(log)})
    assert result.returncode == 0
    text = log.read_text(encoding="utf-8")
    record = json.loads(text.strip())
    assert record["tool"] == "Bash"
    assert record["session_id"] == "s1"
    assert "GB82" not in text  # no tool input in the audit log
