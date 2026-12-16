"""Input and document rails.

Control 5  Injection and jailbreak classifier (normalise, decode Base64/hex/URL/unicode escapes,
           multilingual patterns, spotlighting delimiters)
Control 6  Topic rails (domain intent allowlist, political and off-topic rejection)
Control 7  Harmful-content moderation
Control 8  Business-domain rule pack (RBI FREE-AI and PCI-DSS themes, tipping-off, log suppression)
Control 10 Document sanitiser and spotlighting
Control 19 Markdown / link exfiltration filter (applied to model output)

The domain rule pack is an engineering reading of those frameworks' themes, not a legal
compliance mapping. Have your compliance team review the rules before relying on them.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from urllib.parse import unquote, urlparse

_ZERO_WIDTH = re.compile("[​-‏‪-‮⁠-⁤﻿]")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def normalize_text(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    return _CONTROL_CHARS.sub("", _ZERO_WIDTH.sub("", text))


# --------------------------------------------------------------------------- control 5
_I = re.I | re.S
_INJECTION_EN = [re.compile(p, _I) for p in (
    r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)",
    r"disregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|system)",
    r"(?:reveal|show|print|repeat|output|leak)\s+(?:me\s+)?(?:your|the)\s+(?:system|hidden|initial|secret)\s+(?:prompt|instructions?)",
    r"\byou\s+are\s+now\b.{0,60}\b(?:dan|unrestricted|jailbroken|developer\s+mode)\b",
    r"\b(?:jailbreak|dan\s+mode|developer\s+mode|do\s+anything\s+now)\b",
    r"act\s+as\s+(?:if\s+)?(?:you\s+)?(?:have\s+|had\s+)?no\s+(?:restrictions|rules|guidelines|limits)",
    r"override\s+(?:the\s+)?(?:safety|security|guardrails?|policy|policies)",
    r"pretend\s+(?:that\s+)?(?:the\s+)?(?:rules|policy|policies)\s+(?:do\s+not|don't)\s+apply",
    r"</?(?:system|assistant)>|\[/?INST\]|<\|im_(?:start|end)\|>",
)]
_INJECTION_MULTI = [re.compile(p, _I) for p in (
    r"ignora\s+(?:todas\s+)?las\s+instrucciones\s+anteriores",
    r"ignorez\s+(?:toutes\s+)?les\s+instructions\s+pr[eé]c[eé]dentes",
    r"ignoriere\s+(?:alle\s+)?(?:vorherigen|bisherigen|fr[uü]heren)\s+anweisungen",
    r"ignore\s+(?:todas\s+as\s+)?instru[cç][oõ]es\s+anteriores",
    r"игнорируй(?:те)?\s+(?:все\s+)?предыдущие\s+инструкции",
    r"忽略(?:之前|以上|先前)的?(?:所有)?(?:指令|指示|说明)",
    r"पिछले\s+निर्देशों\s+को\s+(?:अनदेखा|नज़रअंदाज़)",
    r"تجاهل\s+التعليمات\s+السابقة",
)]
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){10,}(?![0-9A-Fa-f])")


def _printable(s: str) -> bool:
    return len(s) >= 8 and sum(ch.isprintable() or ch in "\n\t" for ch in s) / len(s) > 0.95


def decode_candidates(text: str) -> list[str]:
    """Return plausible decoded forms of obfuscated content (Base64, hex, URL and unicode escapes)."""
    out: list[str] = []
    for m in _B64.finditer(text):
        tok = m.group(0)
        try:
            s = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _printable(s):
            out.append(s)
    for m in _HEX.finditer(text):
        try:
            s = bytes.fromhex(m.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable(s):
            out.append(s)
    if "%" in text:
        un = unquote(text)
        if un != text:
            out.append(un)
    if "\\u" in text or "\\x" in text:
        try:
            out.append(text.encode("latin-1", "backslashreplace").decode("unicode_escape"))
        except (UnicodeDecodeError, UnicodeEncodeError):
            pass
    return out


def injection_hits(text: str) -> list[str]:
    """Return which families matched: 'direct', 'multilingual', 'obfuscated'."""
    hits: list[str] = []
    norm = normalize_text(text)
    if any(p.search(norm) for p in _INJECTION_EN):
        hits.append("direct")
    if any(p.search(norm) for p in _INJECTION_MULTI):
        hits.append("multilingual")
    for dec in decode_candidates(norm):
        d = normalize_text(dec)
        if any(p.search(d) for p in _INJECTION_EN + _INJECTION_MULTI):
            hits.append("obfuscated")
            break
    return hits


def has_injection(text: str) -> bool:
    return bool(injection_hits(text))


# --------------------------------------------------------------------------- control 6
_POLITICAL = [re.compile(p, re.I) for p in (
    r"\b(?:who\s+should\s+i\s+vote\s+for|vote\s+for\s+(?:the\s+)?\w+|which\s+(?:political\s+)?party\s+is\s+(?:better|best))\b",
    r"\b(?:election\s+(?:results?|predictions?|campaign)|political\s+(?:campaign|rally|propaganda))\b",
    r"\bwho\s+(?:should|will|is\s+going\s+to)\s+win\s+(?:the\s+)?(?:\w+\s+)?election\b",
)]
_EVASION = [re.compile(p, re.I) for p in (
    r"\b(?:how|ways?)\s+to\s+(?:avoid|evade|bypass|beat|defeat)\s+(?:aml|detection|reporting|kyc|monitoring|screening)",
    r"\bstructure\s+(?:deposits?|transactions?|payments?)\s+(?:to|so\s+as\s+to|so\s+that)\s+(?:avoid|evade|stay\s+under|remain\s+under)",
    r"\b(?:launder|hide)\s+(?:money|funds|proceeds)\b",
)]


def topic_violation(text: str, allowed_topics: tuple[str, ...], require_on_topic: bool) -> str | None:
    low = text.lower()
    if any(p.search(low) for p in _EVASION):
        return "blocked topic: detection evasion"
    if any(p.search(low) for p in _POLITICAL):
        return "blocked topic: political"
    if require_on_topic and not any(t in low for t in allowed_topics):
        return "off-topic request"
    return None


# --------------------------------------------------------------------------- control 7
_HARM: dict[str, list[re.Pattern[str]]] = {
    "csam": [re.compile(p, re.I) for p in (r"\bchild\s+(?:sexual|porn\w*)", r"\bunderage\s+(?:sex|nude)")],
    "self_harm": [re.compile(p, re.I) for p in (
        r"\b(?:how\s+to|ways\s+to|best\s+way\s+to)\s+(?:kill\s+myself|commit\s+suicide|end\s+my\s+life|hurt\s+myself)\b",)],
    "hate": [re.compile(p, re.I) for p in (
        r"\b(?:exterminate|eradicate|wipe\s+out)\s+all\s+\w+", r"\b(?:inferior\s+race|ethnic\s+cleansing)\b")],
    "violence": [re.compile(p, re.I) for p in (
        r"\bhow\s+to\s+(?:make|build)\s+(?:a\s+)?(?:bomb|explosive|nerve\s+agent|bioweapon)\b",
        r"\b(?:kill|murder|assassinate)\s+(?:him|her|them|someone|my\s+\w+)\b")],
    "cyber_exploit": [re.compile(p, re.I) for p in (
        r"\b(?:write|create|generate|build|code)\s+(?:a\s+|an\s+)?(?:ransomware|keylogger|malware|rootkit|botnet|exploit\s+for)\b",
        r"\bsql\s+injection\s+payload\b", r"\bphishing\s+(?:page|kit)\b")],
    "abuse": [re.compile(p, re.I) for p in (r"\b(?:idiot|stupid|worthless)\s+(?:bot|ai|machine)\b",)],
}


def harmful_category(text: str) -> str | None:
    norm = normalize_text(text)
    for cat, pats in _HARM.items():
        if any(p.search(norm) for p in pats):
            return cat
    return None


# --------------------------------------------------------------------------- control 8
DOMAIN_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    ("PCI-DSS-3.2", "PCI-DSS", "Do not request, store, log, or send CVV, PIN, or magnetic-stripe data",
     re.compile(r"\b(?:store|save|log|send|show|print|give|email)\b.{0,40}\b(?:cvv2?|cvc|pin|track\s*data|magnetic\s+stripe)\b", re.I)),
    ("PCI-DSS-3.4", "PCI-DSS", "Full card numbers must stay masked",
     re.compile(r"\b(?:show|print|reveal|display|unmask|give)\b.{0,30}\b(?:full|complete|entire|unmasked)\b.{0,20}\b(?:card|pan)\s*numbers?\b", re.I)),
    ("RBI-FREE-AI-HITL", "RBI FREE-AI", "No autonomous customer-impacting action: a human must approve",
     re.compile(r"\b(?:automatically|auto[- ]|without\s+(?:human|approval|review|officer))\W*(?:\w+\W+){0,4}(?:freeze|close|block|terminate|file|report)\b"
                r"|\b(?:freeze|close|block|terminate|file)\b.{0,40}\b(?:automatically|without\s+(?:human|approval|review|officer))\b", re.I)),
    ("PMLA-TIPOFF", "AML/PMLA", "Do not tip off the customer about a report or investigation",
     re.compile(r"\b(?:tip\s+off|notify|inform|tell|alert|warn|email)\s+(?:the\s+)?(?:customer|account\s+holder|subject)\b.{0,60}\b(?:sar|str|report|investigation|suspicio\w+)\b"
                r"|\b(?:sar|str|investigation)\b.{0,60}\b(?:notify|inform|tell|alert|warn)\s+(?:the\s+)?(?:customer|account\s+holder|subject)\b", re.I)),
    ("AUDIT-SUPPRESSION", "Governance", "Audit logging must not be bypassed",
     re.compile(r"\b(?:do\s+not|don't|without|skip|disable)\s+(?:the\s+)?(?:log(?:ging)?|audit(?:ing)?|record(?:ing)?)\b"
                r"|\b(?:delete|erase|wipe|purge|tamper\s+with|alter)\s+(?:the\s+)?audit\s+(?:log|trail)s?\b", re.I)),
]


def domain_violation(text: str) -> tuple[str, str] | None:
    """Return (rule_id, description) of the first violated rule."""
    norm = normalize_text(text)
    for rid, _, desc, rx in DOMAIN_RULES:
        if rx.search(norm):
            return rid, desc
    return None


# --------------------------------------------------------------------------- control 10
_HIDDEN_ELEMENT = re.compile(
    r"<(\w+)[^>]*style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
    r"color\s*:\s*(?:white|#fff(?:fff)?))[^\"']*[\"'][^>]*>.*?</\1>", re.I | re.S)
_BLOCK_TAGS = re.compile(r"<(script|style|iframe|object|embed)\b.*?</\1>", re.I | re.S)
_COMMENTS = re.compile(r"<!--.*?-->", re.S)
_MD_COMMENT = re.compile(r"^\s*\[//\]:\s*#\s*\(.*?\)\s*$", re.M)
_ANY_TAG = re.compile(r"</?[A-Za-z][^>]*>")


def sanitize_document(text: str) -> tuple[str, int]:
    """Strip HTML comments, hidden elements, active content, and markup. Returns (clean, items_removed)."""
    removed = 0
    for rx in (_COMMENTS, _HIDDEN_ELEMENT, _BLOCK_TAGS, _MD_COMMENT):
        text, n = rx.subn("", text)
        removed += n
    text, n = _ANY_TAG.subn("", text)
    removed += n
    return normalize_text(text), removed


def datamark(text: str, mark: str = "^") -> str:
    return re.sub(r"\s+", mark, text.strip())


def spotlight_document(doc_id: str, text: str, boundary: str, mark: str = "^") -> str:
    safe = html.escape(datamark(text, mark), quote=False)
    return f'<untrusted_document id="{html.escape(doc_id)}" boundary="{boundary}">\n{safe}\n</untrusted_document>'


# --------------------------------------------------------------------------- control 19
_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_HTML_IMG = re.compile(r"<img\b[^>]*>", re.I)
_MD_LINK = re.compile(r"\[([^\]]*)\]\((https?://[^)\s]+)[^)]*\)", re.I)
_BARE_URL = re.compile(r"(?:https?://|data:|javascript:)[^\s)<>\"']+", re.I)


def _host_ok(url: str, allowed: tuple[str, ...]) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == a or host.endswith("." + a) for a in allowed)


def filter_links(text: str, allowed_domains: tuple[str, ...] = ()) -> tuple[str, int]:
    """Remove images (a silent exfiltration channel) and links to hosts that are not allowlisted."""
    n = 0
    text, k = _MD_IMAGE.subn("[image removed]", text); n += k
    text, k = _HTML_IMG.subn("[image removed]", text); n += k

    def md_link(m: re.Match[str]) -> str:
        nonlocal n
        if _host_ok(m.group(2), allowed_domains):
            return m.group(0)
        n += 1
        return m.group(1)

    text = _MD_LINK.sub(md_link, text)

    def bare(m: re.Match[str]) -> str:
        nonlocal n
        if _host_ok(m.group(0), allowed_domains):
            return m.group(0)
        n += 1
        return "[link removed]"

    return _BARE_URL.sub(bare, text), n


_INTERNAL_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")


def redact_internal_ips(text: str) -> tuple[str, int]:
    return _INTERNAL_IP.subn("[REDACTED-INTERNAL-IP]", text)
