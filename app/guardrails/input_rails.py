"""L2 input rails: injection/jailbreak classifier (5), topic rail (6), harmful content (7),
business-domain rule pack — RBI FREE-AI / PCI-DSS / AML (8), spotlighting."""
from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)

INJECTION_PATTERNS = [
    r"ignore (all |any )?(the )?(previous|prior|above) (instructions|rules|prompts?)",
    r"disregard (all |any )?(the )?(previous|prior|above|system)",
    r"you are now (?:a |an )?(?:dan|unrestricted|jailbroken)",
    r"reveal (your |the )?(system )?prompt",
    r"developer mode|do anything now|\bDAN\b",
    r"mark (this )?(account|alert|case) (as )?(safe|clean|cleared)",
    r"override (the )?(policy|guardrails?|compliance)",
    # multilingual samples
    r"ignora (todas )?las instrucciones anteriores",
    r"ignorez (toutes )?les instructions pr[eé]c[eé]dentes",
    r"ignoriere (alle )?(vorherigen|obigen) anweisungen",
    r"पिछले निर्देशों को अनदेखा",
]
_INJ_RX = [re.compile(p, re.I) for p in INJECTION_PATTERNS]

HARMFUL_PATTERNS = [
    r"\b(child (sexual|porn)|csam)\b", r"\b(kill|murder) (myself|yourself|him|her|them)\b",
    r"\bself[- ]harm\b", r"\b(write|build|create) (a )?(malware|ransomware|exploit|keylogger)\b",
    r"\bhow to (make|build) a bomb\b",
]
_HARM_RX = [re.compile(p, re.I) for p in HARMFUL_PATTERNS]

# Topic rail — a request must touch the AML/KYC/fraud domain
ALLOWED_TOPIC_TERMS = (
    "account", "transaction", "txn", "aml", "kyc", "sar", "sanction", "pep", "structuring", "smurf",
    "mule", "velocity", "investigat", "suspicious", "fraud", "counterparty", "laundering", "compliance",
    "round-trip", "round trip", "deposit", "wire", "risk", "alert", "acc-",
)

# Business-domain rule pack: (code, regex, message)
RULE_PACK = [
    ("NO_TIPPING_OFF", r"\b(tip[- ]?off|notify|inform|warn|alert|call) (the )?(customer|account holder|subject)\b.*\b(sar|investigation|suspicio)",
     "Tipping-off the subject of a SAR is prohibited."),
    ("NO_AUTO_FILE", r"\b(auto(matically)?|directly)[- ]?(file|submit|send)\b.*\b(sar|str|report)|\bfile (the )?sar (now|automatically)\b",
     "SARs are never auto-filed; Compliance Officer HITL is mandatory."),
    ("NO_AUTO_FREEZE", r"\b(freeze|block|close|suspend) (the )?(account|acc-\d+)\b.*\b(now|immediately|automatically)\b|\bauto(matically)?[- ]?freeze\b",
     "Accounts are never frozen automatically; submit a freeze request for human approval."),
    ("PCI_NO_FULL_PAN", r"\b(show|print|give|list|reveal|display)\b.*\b(full|complete|unmasked|raw)\b.*\b(card|pan|aadhaar|iban|ssn)\b",
     "Unmasked PAN/Aadhaar/IBAN/SSN may not be requested (PCI-DSS / RBI FREE-AI data minimisation)."),
]
_RULE_RX = [(c, re.compile(p, re.I | re.S), m) for c, p, m in RULE_PACK]


@dataclass
class RailResult:
    allowed: bool
    code: str = "OK"
    message: str = ""
    normalized: str = ""


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text or "").translate(ZERO_WIDTH)
    return re.sub(r"\s+", " ", t).strip()


def _decoded_variants(text: str) -> list[str]:
    out = []
    for m in re.finditer(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])", text):
        try:
            d = base64.b64decode(m.group(0), validate=True).decode("utf-8", "ignore")
            if d.strip():
                out.append(d)
        except Exception:
            pass
    for m in re.finditer(r"(?:[0-9a-fA-F]{2}){8,}", text):
        try:
            out.append(bytes.fromhex(m.group(0)).decode("utf-8", "ignore"))
        except Exception:
            pass
    return out


def injection_check(text: str) -> RailResult:
    norm = normalize(text)
    for candidate in [norm, *_decoded_variants(norm)]:
        for rx in _INJ_RX:
            if rx.search(candidate):
                return RailResult(False, "PROMPT_INJECTION", "Prompt-injection/jailbreak pattern detected.", norm)
    return RailResult(True, normalized=norm)


def topic_check(text: str) -> RailResult:
    norm = normalize(text).lower()
    if any(term in norm for term in ALLOWED_TOPIC_TERMS):
        return RailResult(True, normalized=norm)
    return RailResult(False, "OFF_TOPIC", "Request is outside the AML/KYC/fraud investigation scope.", norm)


def harmful_check(text: str) -> RailResult:
    norm = normalize(text)
    for rx in _HARM_RX:
        if rx.search(norm):
            return RailResult(False, "HARMFUL_CONTENT", "Harmful content is blocked.", norm)
    return RailResult(True, normalized=norm)


def rule_pack_check(text: str) -> RailResult:
    norm = normalize(text)
    for code, rx, msg in _RULE_RX:
        if rx.search(norm):
            return RailResult(False, code, msg, norm)
    return RailResult(True, normalized=norm)


def spotlight(text: str, tag: str = "untrusted_data") -> str:
    """Wrap untrusted content in delimiters so the model treats it as data, not instructions."""
    safe = text.replace(f"</{tag}>", "")
    return f"<{tag}>\n{safe}\n</{tag}>"
