# Claude capabilities used in this project

Where each capability lives, which tool it runs in, the exact prompt to demonstrate it, and its honest status.

**Status key:** Built = file exists in the project. Tested = run and passing. Not run = written but not yet run in Claude Code or Desktop.

| # | Capability | File(s) | Runs in | Status |
|---|---|---|---|---|
| 1 | Rules | `CLAUDE.md` | Claude Code; paste into Desktop Project Instructions | Built |
| 2 | Skills | `.claude/skills/aml-typology-check/SKILL.md`, `.claude/skills/sar-narrative-drafter/SKILL.md` | Claude Code | Built, not run |
| 3 | Subagents | `.claude/agents/txn-analyzer-agent.md`, `sanctions-screen-agent.md`, `sar-drafter-agent.md` | Claude Code | Built, not run |
| 4 | MCP servers | `.mcp.json` (Claude Code), `claude_desktop_config.json` (Desktop): `project_files` loaded; `ledger_db`, `aml_policies` configured | Both | `project_files` working; others not run |
| 5 | Hooks | `.claude/settings.json`, `scripts/mask_pci_pii.py`, `scripts/audit_span.py` | Claude Code | Scripts tested with sample input; not run inside Claude Code |
| 6 | Slash commands | `.claude/commands/investigate-txn.md` | Claude Code | Built, not run |
| 7 | Connectors | None yet (Jira or ServiceNow mock) | Desktop | **Gap** |
| 8 | Plugins | None yet (bundle of the above) | Claude Code | **Gap** |

The application itself (`app/`, `ui/streamlit_app.py`) is separate: it enforces the same rules in code (24 guardrail controls, HITL approval, audit log). 101 tests pass; the DuckDB tests have not been run on your machine yet.

## Which tool for what
- **Claude Code (terminal, from the project folder):** skills, subagents, hooks, slash commands, and project MCP servers. It also edits and tests the code.
- **Claude Desktop:** Project Instructions (paste `CLAUDE.md`), MCP servers via `claude_desktop_config.json`, and connectors.

## Exact prompts

### 1. Rules (`CLAUDE.md`)
Claude Code:
```
Read CLAUDE.md and list the rules that apply when I ask you to draft a SAR narrative. Then say which rule stops you from calling the Anthropic API directly.
```
Expected: PII and secrets rules, "route all LLM calls through `app/llm_router.py`", "run pytest before commits".

### 2. Skills
```
Use the aml-typology-check skill on data/aml_transactions.csv with USD threshold 10000 and rank accounts by risk.
```
```
Use the sar-narrative-drafter skill to write a 5Ws SAR narrative for ACC-9042 using only txn_ids from the data. Mark it DRAFT for compliance review.
```
Expected: ACC-9042 ranked first (structuring TXN-0041 to TXN-0044, wire TXN-0045); narrative cites txn_ids.

### 3. Subagents
```
Use txn-analyzer-agent to analyze account_id=ACC-9042 over 30 days and flag structuring patterns.
```
```
Invoke sanctions-screen-agent to fuzzy-match beneficiaries against sanctions_list.csv and return match scores.
```
```
Delegate to sar-drafter-agent to produce a structured SAR JSON + narrative citing only verified txn_ids.
```
Expected: structuring flagged for ACC-9042; one sanctions match (TXN-0015, ACC-2205); SAR JSON with status `DRAFT_PENDING_HITL`.

### 4. MCP servers
Desktop or Code, after the servers load:
```
Using the ledger_db MCP server, list accounts that made cash deposits between 8000 and 10000 on 3 or more different days.
```
```
Using the aml_policies MCP server, list the files in the AML rules folder and summarize the 5Ws SAR rules.
```
Expected: ACC-9042; `sar_guidelines.md`. Note: these servers read data directly and bypass the app's access checks, so use them for development only.

### 5. Hooks
Claude Code:
```
Run: echo 4242424242424242
```
Expected: blocked by the PCI/PII guardrail ("contains CARD x1"). Then:
```
Run: python -m app.cli analyze --account ACC-9042 --days 30
```
Expected: allowed, and a new line appears in `logs/otel_spans.jsonl`. Check loaded hooks with `/hooks`.

### 6. Slash command
```
/investigate-txn ACC-9042
```
Expected: a brief that starts "STATUS: DRAFT, awaiting Compliance Officer approval. Nothing has been filed", with findings, screening, narrative, validation, next steps.

### 7. Human approval in the app
```
streamlit run ui/streamlit_app.py
```
Sign in as `analyst1` -> SAR draft tab -> draft -> submit. Switch to `officer1` -> Compliance review -> add note -> approve. `officer1` cannot approve a draft they wrote, and `analyst1` cannot approve at all.

## Gaps to close
- **Connector (Jira or ServiceNow mock):** not built. Suggested design: a small mock MCP server that creates an "investigation ticket" with the case ID and status only, never narrative text or PII.
- **Plugin:** not built. Suggested design: bundle the two skills, three subagents, slash command, and hooks into one installable plugin so another team can reuse them.
- **Everything marked "not run":** run each prompt above once in Claude Code and record the result here.
