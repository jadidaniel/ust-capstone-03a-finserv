# CLAUDE.md — FinServ AML/KYC Investigator (Project 03a)

## Non-negotiable rules
- Strictly mask all PANs (cards, Luhn-validated), IBANs, SSNs, Aadhaar and Indian PAN numbers **before any prompt leaves the service**. Use `app/guardrails/pii_vault.py` — never ad-hoc regexes.
- NEVER auto-file a SAR or freeze a bank account. Every SAR draft returns `requires_compliance_hitl = True`; filing/freezing only happens via the human-approval endpoints.
- Cite exact `txn_id` and `timestamp` for every anomaly in SAR narratives. Never invent a transaction ID or amount; the groundedness check must pass.
- Always route LLM calls through `app/llm_router.py` (Claude primary → Ollama `llama3.1:8b` fallback via circuit breaker). Never call the Anthropic SDK directly elsewhere.
- Never log real PII or secrets. Test/seed data is synthetic only. Card/Aadhaar/PAN test values are generated at runtime (`app/synth.py`); do not paste literal values into files.
- KYC findings (name/address/image) must never put the customer's name or street address into an LLM prompt; use `customer_id` + rule + detail only.
- Comply with RBI FREE-AI and PCI-DSS data-minimisation rules. Do not "tip off" the customer.
- `.env*` files are never committed. Do not commit unless the user asks.

## Layout
- `app/` FastAPI service. `app/agents/` = TxnAnalyzer, SanctionsScreen, SARDrafter + LangGraph pipeline. `app/guardrails/` = the 24 controls (see `app/guardrails/controls.py`).
- `data/` synthetic ledger (`aml_transactions.csv`), `sanctions_list.csv`, `aml_rules/`. Regenerate with `python scripts/generate_data.py`.
- `policies/` policy-as-code (OPA/Rego reference + JSON data evaluated by `app/guardrails/policy.py`).
- `ui/streamlit_app.py` Compliance Officer HITL dashboard.
- `tests/` pytest; `test_guardrails_24.py` and `test_eval_gate.py` are the CI/go-live gates.

## Workflow
- Contract first: `docs/openapi.json` (regenerate via `python scripts/export_openapi.py`) is the API contract.
- Before committing run `pytest -q`. PRs need passing tests, the 24-control check and one peer review.
- Skills: `aml-typology-check`, `sar-narrative-drafter`, `kyc-screening`. Subagents: `txn-analyzer-agent`, `sanctions-screen-agent`, `sar-drafter-agent`. Slash command: `/investigate-txn <ACCOUNT_ID>`.
