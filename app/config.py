from __future__ import annotations

import os
from pathlib import Path

try:  # optional .env support
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # pragma: no cover
    pass

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("DATA_DIR", ROOT / "data"))
POLICY_DIR = Path(os.getenv("POLICY_DIR", ROOT / "policies"))
LOG_DIR = Path(os.getenv("LOG_DIR", ROOT / "logs"))


def env(name: str, default: str = "") -> str:
    return os.getenv(name, default)


PRIMARY_MODEL = env("PRIMARY_MODEL", "claude-sonnet-4-5")
FALLBACK_MODEL = env("FALLBACK_MODEL", "llama3.1:8b")
OLLAMA_URL = env("OLLAMA_BASE_URL", "http://localhost:11434/api/chat")
LLM_MODE = env("LLM_MODE", "live")  # live | mock
GUARDRAILS_MODE = env("GUARDRAILS_MODE", "FULL_PRODUCTION")
AUTH_MODE = env("AUTH_MODE", "dev_hs256")
OIDC_DEV_SECRET = env("OIDC_DEV_SECRET", "change-me-dev-only")
OIDC_ISSUER = env("OIDC_ISSUER", "https://auth.ust-capstone.internal")
OIDC_AUDIENCE = env("OIDC_AUDIENCE", "aml-investigator")
ZDR_ATTESTED = env("ZDR_ATTESTED", "false").lower() == "true"
RPM_LIMIT = int(env("RPM_LIMIT", "30"))
DAILY_TOKEN_BUDGET = int(env("DAILY_TOKEN_BUDGET", "200000"))
FREEZE_LIMIT_USD = float(env("FREEZE_LIMIT_USD", "50000"))
EGRESS_ALLOWLIST = [h for h in env("EGRESS_ALLOWLIST", "api.anthropic.com,localhost,127.0.0.1,ollama").split(",") if h]
