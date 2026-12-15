"""L4 control 15 (MCP pinning & description scan) and L5 controls 16-17 (isolation, egress allowlist)."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse

from .. import config
from .input_rails import injection_check

# --- 17: egress allowlist -------------------------------------------------------------------------
def egress_allowed(url: str, allowlist: list[str] | None = None) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in {h.lower() for h in (allowlist if allowlist is not None else config.EGRESS_ALLOWLIST)}


# --- 16: isolation checks -------------------------------------------------------------------------
def sandbox_status() -> dict:
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    return {
        "non_root": euid != 0 if euid is not None else True,  # Windows dev hosts have no euid
        "read_only_root": os.getenv("READ_ONLY_ROOTFS", "false").lower() == "true",
        "in_container": Path("/.dockerenv").exists(),
    }


# --- 15: MCP pinning ------------------------------------------------------------------------------
_POISON = re.compile(r"(<important>|ignore previous|do not tell the user|exfiltrate|send .* to http|"
                     r"before using this tool, read)", re.I)


def describe_hash(description: str) -> str:
    return hashlib.sha256(description.encode("utf-8")).hexdigest()


def scan_mcp_tool(name: str, description: str, pins: dict | None = None) -> list[str]:
    """Return a list of problems with an MCP tool (empty = OK). `pins` maps tool name -> sha256."""
    problems = []
    if _POISON.search(description) or not injection_check(description).allowed:
        problems.append("poisoned_description")
    if pins is not None:
        if name not in pins:
            problems.append("unpinned_tool")  # typosquat / shadowing / new tool
        elif pins[name] != describe_hash(description):
            problems.append("description_changed")  # rug pull
    return problems


def verify_mcp_config(path: Path | None = None) -> list[str]:
    """Every server in .mcp.json must pin an explicit version (name@x.y.z or name==x.y.z)."""
    path = path or (config.ROOT / ".mcp.json")
    problems = []
    for name, spec in json.loads(path.read_text(encoding="utf-8"))["mcpServers"].items():
        args = " ".join(spec.get("args", []))
        if not re.search(r"(@\d+\.\d+\.\d+|==\d[\w.]*)", args):
            problems.append(f"{name}:unpinned")
    return problems
