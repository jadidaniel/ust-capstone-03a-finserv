# ust-capstone-03a-finserv

Project 03a: Financial Services Fraud, AML & KYC Investigation Assistant (Team FinServ)

An AI copilot that analyses a synthetic bank ledger for structuring / velocity / mule / round-tripping patterns,
screens counterparties against a mock sanctions/PEP list, and drafts a **grounded 5Ws SAR narrative** for
**Compliance Officer human-in-the-loop** approval. It never files a SAR or freezes an account.

```
Investigator UI -> OIDC/OBO -> L2 input rails + PII vault -> LangGraph (TxnAnalyzer -> SanctionsScreen -> SARDrafter)
   -> L6 output DLP + groundedness + schema -> OTel / SIEM audit        (LLM: Claude primary -> Ollama llama3.1:8b fallback)
```

## Quick start (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python scripts\generate_data.py        # regenerate synthetic data (already present in data/)
Copy-Item .env.example .env                              # add ANTHROPIC_API_KEY, or set LLM_MODE=mock for offline
.\.venv\Scripts\python -m pytest -q                      # unit + 24-control + eval gates
.\.venv\Scripts\python -m uvicorn app.main:app --reload  # API   http://localhost:8000/docs
.\.venv\Scripts\python -m streamlit run ui\streamlit_app.py   # HITL dashboard (needs the API running)
ollama pull llama3.1:8b                                  # local fallback model
```

With no `ANTHROPIC_API_KEY` and no Ollama running, the drafter falls back to a **deterministic template** built
only from verified findings (`provider = deterministic_template`), so the pipeline still works end to end.

## Layout

| Path | What |
|---|---|
| `CLAUDE.md`, `.claude/` | Rules, skills (`aml-typology-check`, `sar-narrative-drafter`), subagents, `/investigate-txn`, hooks |
| `.mcp.json` | Pinned MCP servers (`ledger_db` SQLite, `aml_policies` filesystem) |
| `app/llm_router.py` | Claude -> Ollama failover with a real circuit breaker |
| `app/agents/` | `txn_analyzer` (DuckDB), `sanctions_screen` (rapidfuzz), `kyc_screen` (name/address/image), `sar_drafter`, LangGraph `pipeline` |
| `app/guardrails/` | The 24 controls; `controls.py` is the registry + live probes |
| `policies/` | `aml_policy.json` (evaluated at runtime) + `aml_policy.rego` (OPA reference) |
| `data/` | Synthetic ledger (50 txns / 5 accounts), `sanctions_list.csv`, `aml_rules/`, `investigators.json` |
| `tests/` | `test_guardrails_24.py`, `test_eval_gate.py`, API/router/agent tests |
| `docker-compose.prod.yml`, `nginx/`, `squid/`, `otel/` | Hardened prod stack with egress allowlist |
| `docs/openapi.json` | API contract (regenerate: `python scripts/export_openapi.py`) |

## Seeded scenarios

| Account | Scenario | Expected |
|---|---|---|
| ACC-9042 | 4 consecutive days of $9,800 cash deposits, then $39,000 wire to "Nord Star Trading LLC" | STRUCTURING (TXN-0001..0004) + sanctions MATCH SAN-001 |
| ACC-7731 | 4 P2P credits from distinct senders, ~all wired out same day | MULE_PASS_THROUGH + VELOCITY |
| ACC-5520 | Card / IBAN / Aadhaar / PAN / SSN-shaped values in memos | PII masking tests (values synthesised at runtime) |
| ACC-3108 | Money out to and back from "Helix Trading FZE" within 72h | ROUND_TRIPPING |
| ACC-1204 | Clean baseline, one payment fuzzy-matching a PEP | no anomalies; PEP MATCH |

No card/Aadhaar/PAN-looking value is stored in any file: data files hold `{{SYNTH_PAN_1}}`-style placeholders that
`app/synth.py` expands in memory (Luhn / Verhoeff / mod-97 valid), and tests synthesise their own.

## KYC screening (name / address / image)

`GET /api/v1/kyc/{account_id}` (and the `kyc` block of every SAR draft; dashboard tabs) screens the account's customer profile
in `data/kyc_customers.csv`:

| Axis | What it checks | Seeded example |
|---|---|---|
| Name | name + aliases vs sanctions/PEP list, corroborated by DOB | ACC-1204 -> `NAME_PEP_MATCH` (PEP-005) |
| Address | PO box, high-risk country, registered-agent / sanctioned address, address shared by several customers | ACC-9042 PO box; ACC-7731 IR; ACC-3108 + ACC-1204 shared registered-agent address |
| Image | perceptual hash (dHash) vs image watchlist, same picture on another customer, editing software in metadata, low resolution | ACC-7731 re-uses ACC-9042's ID image; ACC-3108 selfie hits the watchlist; ACC-5520 ID shows Photoshop metadata |

Images in `data/kyc_images/` are abstract synthetic patterns (no real people). Image screening is hash-based: it is **not** face
recognition or document forensics, and there is no upload endpoint yet (images are read from the server-side data folder).

## Go-live gate and deploy

```powershell
$env:LLM_MODE = "mock"; .\.venv\Scripts\python scripts\go_live_gate.py     # APPROVE_DEPLOY / BLOCK_DEPLOY
ollama pull llama3.1:8b
# create .env.prod (never commit). Provide nginx/certs/tls.crt + tls.key, e.g.:
#   openssl req -x509 -nodes -newkey rsa:2048 -days 30 -subj "/CN=localhost" -keyout nginx/certs/tls.key -out nginx/certs/tls.crt
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build
curl.exe -fsSk https://localhost/healthz
curl.exe -fsSk -X POST https://localhost/api/v1/smoke-test -H "Authorization: Bearer $env:OIDC_TOKEN"
```

## Known limits

- **Auth:** `AUTH_MODE=dev_hs256` (local signed tokens, `/api/v1/dev/token`) is what the tests and Streamlit UI use.
  `AUTH_MODE=oidc` validates RS256/ES256 via the issuer's JWKS (PyJWT) but is untested without a live IdP, and the
  Streamlit dashboard has no OIDC login flow yet - in prod mode call the API with real tokens.
- **ZDR (control 3)** is a contractual/org setting; the app records `ZDR_ATTESTED` and keeps Ollama as the private path.
- **OPA:** policy runs in-process from `aml_policy.json`; the `.rego` file is the equivalent reference for an OPA sidecar.
- **State** (drafts, freeze requests, rate limits) is in memory - use a database for multi-replica deployments.
- **MCP:** the doc's `@modelcontextprotocol/server-sqlite` does not exist on npm; `.mcp.json` uses the PyPI
  `mcp-server-sqlite` via `uvx` (install `uv` first) against `data/aml_ledger.db` (built by `generate_data.py`).
- The Docker stacks were syntax-validated only (`docker compose config`), not built or run here.
