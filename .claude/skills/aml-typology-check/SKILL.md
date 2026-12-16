---
name: aml-typology-check
description: Screen an account's transactions for AML typologies (structuring, smurfing, rapid movement/layering, sanctions or PEP exposure, unusual card activity) using the project's synthetic data in data/, and report findings with transaction IDs. Use when asked to check, screen, triage or investigate an account or alert for money laundering, or before drafting a SAR narrative.
---

# AML typology check

Check one account (or all accounts) in `data/aml_transactions.csv` for known money-laundering
typologies, and report evidence that an investigator can verify. This skill finds and
describes patterns; it never decides guilt and never files anything.

## Inputs

- Account ID, e.g. `ACC-9042`. If none is given, screen every account and rank them.
- Data (synthetic only):
  - `data/aml_transactions.csv`: transactions (`transaction_id, timestamp, account_id, txn_type, channel, direction, amount, counterparty, branch, country, card_number, memo, ...`)
  - `data/sanctions_list.csv`: sanctions and PEP entries (`entity_id, name, aliases, list_type, ...`)
  - `data/aml_rules/sar_guidelines.md`: typology red flags and SAR writing rules

## Safety rules (from CLAUDE.md, mandatory)

- Never print `card_number` or any card-like number from `memo`. Pass text through
  `GuardrailMiddleware.redact_pii` (L2.2) before showing it, or omit those columns.
- Use account, transaction and entity IDs, not personal details.
- Any LLM call goes through `app/llm_router.py` via the guardrail middleware; never call
  `anthropic` or Ollama directly.
- Filing a SAR or freezing an account is a human-in-the-loop action. Recommend; don't act.

## Steps

1. **Load the data** with DuckDB from the project's virtual environment:

   ```python
   import duckdb
   con = duckdb.connect()
   txns = con.sql("SELECT * EXCLUDE (card_number) FROM 'data/aml_transactions.csv'")
   ```

2. **Run each check** for the account. Thresholds are defaults; say so if you change them.

   | Check | Rule | Query hint |
   |---|---|---|
   | Structuring | ≥3 `CASH_DEPOSIT` credits between $8,000 and $9,999.99 within 7 days | group by account, window over `timestamp` |
   | Smurfing | Structuring deposits made at ≥2 distinct `branch` values | `count(DISTINCT branch)` |
   | Rapid movement / layering | A `WIRE_OUT` ≥ 70% of the credits received in the previous 3 days | self-join on account and time window |
   | High-risk jurisdiction | `country` not `US` on a wire | filter `txn_type LIKE 'WIRE%'` |
   | Sanctions / PEP | `counterparty` equals a sanctions `name` or one of its `aliases` (split on `|`), case-insensitive | join with `data/sanctions_list.csv` |
   | Unusual card activity | Card payments > 3× the account's median card spend | percentile per account |

3. **Score the account**: count the typologies hit. Any sanctions match is high risk on its
   own. Structuring plus layering is high risk. One other flag is medium risk.

4. **Report** in this format:

   ```
   Account: ACC-XXXX        Risk: HIGH | MEDIUM | LOW
   Typologies hit:
   - <typology>: <one-line fact with amounts and dates> (TXN-..., TXN-...)
   Sanctions/PEP: <entity_id and list_type, or "no match">
   Expected vs observed: <how this departs from the account's normal activity>
   Recommended next step: <e.g. escalate for SAR review (human approval required) | monitor | close alert>
   ```

5. If the user wants a SAR draft, follow `data/aml_rules/sar_guidelines.md` (5Ws, facts only,
   no tipping off, masked identifiers) and route the drafting through the guardrail
   middleware so the output carries the AI-generated label.

## Expected results on the synthetic dataset

Use these to sanity-check the queries:

- `ACC-9042`: structuring + smurfing (4 × $9,800 cash at 4 branches, 2026-11-02 to 11-05),
  then layering ($37,500 wire to `AE` on 2026-11-06), counterparty matches `SYN-SAN-002`. HIGH.
- `ACC-5521`: $48,250 wire to `Kestrel Ridge Trading LLC`, matches `SYN-SAN-001`. HIGH.
- `ACC-1017`: card account holding published test card numbers (for L2.2 masking tests);
  no laundering typology expected. LOW.
- `ACC-2210`, `ACC-3385`: ordinary retail activity. LOW.
