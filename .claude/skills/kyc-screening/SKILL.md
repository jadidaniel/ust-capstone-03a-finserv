---
name: kyc-screening
description: Run KYC due-diligence screening on a customer - name screening (sanctions/PEP with DOB corroboration), address screening (PO box, high-risk jurisdiction, registered-agent/sanctioned/shared address) and image screening (watchlist match, duplicate ID reuse, editing metadata, low resolution). Use when assessing customer risk alongside transaction analysis.
---

# KYC screening

Implemented in `app/agents/kyc_screen.py`; exposed at `GET /api/v1/kyc/{account_id}` and inside every SAR draft.

## Checks
| Axis | Rules | Severity |
|---|---|---|
| NAME | `NAME_SANCTION_MATCH/REVIEW`, `NAME_PEP_MATCH/REVIEW` (>=85 match, 70-84 review; DOB equal +5, year differs -15; aliases included) | HIGH / MEDIUM |
| ADDRESS | `PO_BOX`, `HIGH_RISK_JURISDICTION`, `SANCTIONED_ADDRESS`, `REGISTERED_AGENT`, `SHARED_ADDRESS` | HIGH-MEDIUM |
| IMAGE | `WATCHLIST_IMAGE_MATCH`, `DUPLICATE_IMAGE` (dHash hamming <= 8/64), `METADATA_TAMPER`, `LOW_RESOLUTION`, `UNREADABLE_IMAGE` | HIGH-LOW |

## Rules
1. ReBAC applies: only screen accounts the user may see.
2. Findings are facts for a human reviewer, never a verdict. No account action is taken.
3. Never put the customer's name or street address into LLM prompts; findings are written to be LLM-safe (customer_id + rule + detail only).
4. Image screening is perceptual-hash based. It is NOT face recognition or document forensics - say so when reporting.
