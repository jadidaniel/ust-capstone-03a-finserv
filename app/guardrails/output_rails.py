"""L6 output rails: DLP (18), markdown/link exfil filter (19), groundedness (20), canary (21),
schema + encoding validation (22), AI labelling (23)."""
from __future__ import annotations

import html
import re
import secrets
from typing import Any, Callable

from .pii_vault import PIIVault

_INTERNAL_IP = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                          r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]*)\]\((https?://[^)]*)\)")
_RAW_URL = re.compile(r"https?://[^\s)>\]\"']+")
_TXN = re.compile(r"\bTXN-\d{3,}\b")
_AMOUNT = re.compile(r"(?:USD|INR|EUR|\$|₹|€)\s?(\d[\d,]*(?:\.\d+)?)")
_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")

AI_LABEL = "AI-generated draft — requires Compliance Officer review. Not filed."


def map_strings(obj: Any, fn: Callable[[str], str]) -> Any:
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [map_strings(x, fn) for x in obj]
    if isinstance(obj, dict):
        return {k: map_strings(v, fn) for k, v in obj.items()}
    return obj


# 18 — Output DLP
def output_dlp(text: str) -> tuple[str, list[str]]:
    findings: list[str] = []
    res = PIIVault().redact(text)
    if res.count:
        findings.append(f"pii:{','.join(sorted({e['type'] for e in res.entities}))}")
    out = res.text
    if _INTERNAL_IP.search(out):
        findings.append("internal_ip")
        out = _INTERNAL_IP.sub("[INTERNAL_IP]", out)
    return out, findings


# 19 — Markdown / link exfil filter
def exfil_filter(text: str) -> tuple[str, list[str]]:
    findings: list[str] = []
    if _MD_IMAGE.search(text):
        findings.append("markdown_image")
        text = _MD_IMAGE.sub("[image removed]", text)
    if _MD_LINK.search(text):
        findings.append("external_link")
        text = _MD_LINK.sub(r"\1", text)
    if _RAW_URL.search(text):
        findings.append("raw_url")
        text = _RAW_URL.sub("[url removed]", text)
    return text, findings


# 21 — Canary detection
def new_canary() -> str:
    return f"CANARY-{secrets.token_hex(8)}"


def canary_leaked(output: str, canary: str) -> bool:
    return canary in output


# 20 — Groundedness
def groundedness(narrative_text: str, cited_ids: list[str], allowed_ids: set[str],
                 allowed_amounts: set[float], allowed_dates: set[str]) -> dict:
    mentioned = set(_TXN.findall(narrative_text)) | set(cited_ids)
    bad_ids = sorted(mentioned - allowed_ids)
    bad_amounts = []
    for m in _AMOUNT.findall(narrative_text):
        val = float(m.replace(",", ""))
        if not any(abs(val - a) < 0.005 for a in allowed_amounts):
            bad_amounts.append(val)
    bad_dates = sorted(set(_DATE.findall(narrative_text)) - allowed_dates)
    return {
        "grounded": not (bad_ids or bad_amounts or bad_dates),
        "fabricated_txn_ids": bad_ids,
        "ungrounded_amounts": bad_amounts,
        "ungrounded_dates": bad_dates,
        "checked_txn_ids": len(mentioned),
    }


# 22 — Encoding
def html_encode(obj: Any) -> Any:
    return map_strings(obj, lambda s: html.escape(s, quote=False))


# 23 — AI labelling
def ai_label(payload: dict, provider: str, model: str) -> dict:
    payload["ai_generated"] = True
    payload["ai_label"] = AI_LABEL
    payload["provider"] = provider
    payload["model"] = model
    return payload
