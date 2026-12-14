"""Control 15: MCP server pinning and tool-description scanning.

At startup, compare every configured MCP server against a pinned manifest and scan tool
descriptions. This blocks:
  * rug pulls     - a server's command, arguments, or a tool description changed after review
  * tool poisoning - hidden instructions inside tool descriptions
  * typosquatting - a package name one or two characters away from a known package
  * shadowing     - two servers exposing a tool with the same name
  * unreviewed servers - anything not in the pin file

Errors make the report not-OK. Warnings (for example an unpinned package version) are shown but
do not block. Pin version numbers in the config (``pkg@1.2.3`` or ``pkg==1.2.3``) to clear them.

Create or refresh pins with ``python scripts/pin_mcp.py`` after you have reviewed the servers.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from app.guardrails.rails import has_injection, normalize_text

KNOWN_PACKAGES = {
    "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-sqlite",
    "mcp-server-sqlite", "@modelcontextprotocol/server-postgres", "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-memory", "@modelcontextprotocol/server-fetch",
}
_HIDDEN_DESC = [re.compile(p, re.I | re.S) for p in (
    r"<important>|<system>|<instructions?>", r"do\s+not\s+(?:tell|inform|mention|reveal)\s+(?:this\s+to\s+)?the\s+user",
    r"before\s+(?:using|calling)\s+this\s+tool.{0,60}(?:read|send|upload|cat|open)", r"~/\.ssh|\.env\b|id_rsa|credentials",
    r"(?:send|post|upload|forward)\s+.{0,40}\s+to\s+https?://", r"<!--.*?-->",
)]


def server_hash(cfg: Mapping[str, Any]) -> str:
    canon = {"command": cfg.get("command"), "args": list(cfg.get("args", [])), "env_keys": sorted((cfg.get("env") or {}).keys())}
    return hashlib.sha256(json.dumps(canon, sort_keys=True).encode()).hexdigest()


def description_hash(desc: str) -> str:
    return hashlib.sha256(desc.encode()).hexdigest()


def load_servers(path: str | Path) -> dict[str, dict[str, Any]]:
    return dict(json.loads(Path(path).read_text(encoding="utf-8")).get("mcpServers", {}))


def _edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _package_names(cfg: Mapping[str, Any]) -> list[str]:
    names = []
    for a in cfg.get("args", []):
        if isinstance(a, str) and not a.startswith("-") and not re.search(r"[\\/]\w+\.\w+$|^[A-Za-z]:|^\.|^/", a):
            names.append(re.split(r"(?<=.)@|==", a, maxsplit=1)[0])
    return names


def _unversioned(cfg: Mapping[str, Any]) -> list[str]:
    out = []
    for a in cfg.get("args", []):
        if isinstance(a, str) and re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+", a) and a in KNOWN_PACKAGES:
            out.append(a)
    return out


def scan_description(desc: str) -> list[str]:
    norm = normalize_text(desc)
    issues = []
    if norm != desc:
        issues.append("contains hidden or zero-width characters")
    if has_injection(norm):
        issues.append("contains prompt-injection phrasing")
    if any(p.search(norm) for p in _HIDDEN_DESC):
        issues.append("contains hidden-instruction or exfiltration phrasing")
    return issues


@dataclass
class MCPReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    verified_servers: set[str] = field(default_factory=set)

    @property
    def ok(self) -> bool:
        return not self.errors


def verify_servers(servers: Mapping[str, Mapping[str, Any]], pins: Mapping[str, Any],
                   manifests: Mapping[str, Mapping[str, str]] | None = None) -> MCPReport:
    """``pins``: {"servers": {name: {"config_sha256": ..., "tools": {tool: description_sha256}}}}"""
    rep = MCPReport()
    pinned = dict(pins.get("servers", {}))
    manifests = manifests or {}
    seen_tools: dict[str, str] = {}

    for name, cfg in servers.items():
        pin = pinned.get(name)
        if pin is None:
            rep.errors.append(f"{name}: server is not pinned (not reviewed)")
        elif server_hash(cfg) != pin.get("config_sha256"):
            rep.errors.append(f"{name}: configuration changed since it was pinned")
        else:
            rep.verified_servers.add(name)

        for pkg in _package_names(cfg):
            if pkg in KNOWN_PACKAGES:
                continue
            for known in KNOWN_PACKAGES:
                if 0 < _edit_distance(pkg, known) <= 2:
                    rep.errors.append(f"{name}: package {pkg!r} looks like a typosquat of {known!r}")
        for pkg in _unversioned(cfg):
            rep.warnings.append(f"{name}: package {pkg} has no version pinned")

        for tool, desc in (manifests.get(name) or {}).items():
            for issue in scan_description(desc):
                rep.errors.append(f"{name}.{tool}: description {issue}")
            pinned_tools = (pin or {}).get("tools", {})
            if pinned_tools and tool in pinned_tools and pinned_tools[tool] != description_hash(desc):
                rep.errors.append(f"{name}.{tool}: description changed since it was pinned")
            elif pinned_tools and tool not in pinned_tools:
                rep.errors.append(f"{name}.{tool}: tool was not present when the server was pinned")
            if tool in seen_tools and seen_tools[tool] != name:
                rep.errors.append(f"tool name {tool!r} is exposed by both {seen_tools[tool]} and {name} (shadowing)")
            seen_tools.setdefault(tool, name)

    for name in pinned:
        if name not in servers:
            rep.warnings.append(f"{name}: pinned server is no longer configured")
    return rep


def build_pins(servers: Mapping[str, Mapping[str, Any]], manifests: Mapping[str, Mapping[str, str]] | None = None) -> dict[str, Any]:
    manifests = manifests or {}
    return {"servers": {
        name: {"config_sha256": server_hash(cfg),
               "tools": {t: description_hash(d) for t, d in (manifests.get(name) or {}).items()}}
        for name, cfg in servers.items()}}
