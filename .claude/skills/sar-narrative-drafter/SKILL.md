---
name: sar-narrative-drafter
description: Draft a regulator-ready Suspicious Activity Report (SAR) narrative in the 5Ws format (Who, What, When, Where, Why). Every factual claim must cite a verified txn_id and timestamp from the analyser output. Use after an aml-typology-check run, when asked to draft, write or update a SAR narrative or SAR JSON for Compliance Officer review.
---

# SAR narrative drafter

Write a draft SAR for a Compliance Officer to review. The draft is never filed. The
output always carries `requires_compliance_hitl = True`.

## Inputs

- The findings from `aml-typology-check` (typology, `txn_id`s, `timestamp`s, amounts, counterparties).
- The sanctions screen results, if any.
- `data/aml_rules/sar_guidelines.md` for the house format.

## Rules

1. Use only facts from the inputs. If a fact is missing, say so; do not guess.
2. Cite every transaction as `txn_id` plus `timestamp`, for example `TX-1001 (2026-11-03 09:14)`.
3. Never invent a transaction ID, amount or date. Check each one against the analyser output.
4. Mask PAN, IBAN, SSN and Aadhaar numbers. Show only the last four characters of an account number.
5. Keep the narrative in plain prose, third person, past tense, 300 to 600 words.
6. Mark the draft as AI-generated: `[AI-generated content. Verify against source records before acting.]`

## Output

Return two parts:

- `sar_json`: an object with `account_id`, `typologies`, `txn_ids`, `window` (start and end), `counterparties`, `sanctions_matches`, `requires_compliance_hitl: true`.
- `narrative`: the 5Ws text, with every `txn_id` in the narrative also present in `txn_ids`.

Before returning, check that every `txn_id` in the narrative appears in `txn_ids`. If one does not, remove it from the narrative and list it under `unverified`.
