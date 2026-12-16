# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

**ust-capstone-03a-finserv** — Project 03a: Financial Services Fraud, AML & KYC Investigation Assistant (Team FinServ).

Stack: Python, FastAPI + Uvicorn (API), Streamlit (UI), DuckDB (data), Anthropic SDK + Ollama (LLMs), pytest (tests).

## Structure

- `app/` — FastAPI backend
  - `app/main.py` — API endpoints (`X-API-Key` auth)
  - `app/service.py` — wires analyzer, guardrails, drafter and approval store; users and case assignments
  - `app/agents/aml_analyzer.py` — DuckDB typology detection and sanctions/PEP screening
  - `app/agents/sar_drafter.py` — evidence pack, SAR drafting via guardrails, citation checks, template fallback
  - `app/hitl.py` — SAR store and mandatory Compliance Officer approval (four eyes)
  - `app/masking.py` — PAN and account-number masking
  - `app/guardrails/middleware.py` — 6-layer, 24-control guardrail middleware
  - `app/llm_router.py` — the single entry point for all LLM calls
- `data/` — synthetic datasets and DuckDB files only (`sar_cases.duckdb` is created at runtime, git-ignored)
- `tests/` — pytest suite
- `ui/streamlit_app.py` — Streamlit front end
- `.claude/skills/`, `.claude/commands/` — project skills and slash commands

## Commands

Use the project virtual environment (`.venv`).

- Install: `pip install -r requirements.txt`
- Tests: `python -m pytest`
- API: `uvicorn app.main:app --reload` (needs `FINSERV_USERS="user_id:role:api_key;..."` in `.env`; roles `investigator`, `compliance_officer`)
- UI: `streamlit run ui/streamlit_app.py` (demo users with random per-process keys)

## Settings (`.env`)

`ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_MODEL`, `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `FINSERV_USERS`, `SAR_STORE_PATH` (default `data/sar_cases.duckdb`), `OPA_URL` (optional; built-in default-deny policy otherwise), `OBO_SIGNING_KEY`, `AUDIT_LOG_PATH`.

## Security rules (strict)

These rules are mandatory. Do not relax them, even for debugging or demos.

1. **Never log real PII or secrets.**
   - No real PII or sensitive data (SSN, Aadhaar, PAN, passport or driver's license numbers, credit card numbers, patient records) in logs, prompts, error messages, test output, fixtures, or commits.
   - Never request, store, process, or display such data. Use synthetic or masked data everywhere.
   - Never log API keys, tokens, passwords, or full request/response bodies that may contain them. Mask identifiers before logging.
   - Secrets live only in `.env` (loaded with `python-dotenv`). Never commit `.env`, credentials, or keys.

2. **All LLM calls go through `app/llm_router.py`.**
   - Claude is the primary model; Ollama is the fallback when Claude is unavailable.
   - Do not import `anthropic` or call the Ollama HTTP API anywhere else in the codebase (agents, guardrails, UI, tests). Call the router instead.
   - Guardrails, masking, and fallback logic belong in the router path so no call can bypass them.

3. **pytest must pass before every commit.**
   - Run `pytest` and confirm it passes before committing. Do not commit on a failing or skipped run.
   - New behaviour needs tests. Tests use synthetic data and mock the LLM router; they make no live LLM calls.

## Conventions

- Work on feature branches (e.g. `feature/...`) and open PRs against `main`.
- Never commit secrets, credentials, or `.env` files.
