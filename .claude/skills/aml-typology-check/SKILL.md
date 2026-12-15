---
name: aml-typology-check
description: Score transaction batches for AML typologies — structuring/smurfing (just under $10k / ₹50k), rapid velocity, mule pass-through and round-tripping. Use when analysing an account ledger for suspicious patterns.
---

# AML typology check

Score a batch of transactions. Detection is **deterministic code** (`app/agents/txn_analyzer.py`); the LLM only interprets results.

## Typologies and default thresholds
| Typology | Rule | Severity |
|---|---|---|
| Structuring / smurfing | >=3 cash deposits within 7 days, each in [80%, 100%) of the reporting threshold (USD 10,000 / INR 50,000), same account | HIGH |
| Rapid velocity | >=6 transactions inside any rolling 24h window | MEDIUM |
| Mule pass-through | credits from >=3 distinct counterparties within 48h, >=80% moved out within 24h | HIGH |
| Round-tripping | debit to counterparty X and credit back from X within 72h, amounts within 2% | HIGH |

## Procedure
1. Fetch transactions for the account and window through the ledger tool (OBO-scoped — only accounts the investigator may see).
2. Run each rule; emit one anomaly per hit with `type`, `severity`, `txn_ids`, `timestamps`, `total_amount`.
3. Compute a 0–100 risk score (HIGH=30, MEDIUM=15, capped at 100).
4. Every anomaly MUST list the exact `txn_id` and `timestamp` of its evidence. Never estimate or round IDs/amounts.

## Output
JSON list of anomalies plus `risk_score`. Do not recommend freezing the account; that is a human decision.
