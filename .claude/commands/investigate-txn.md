---
description: Run a full AML/KYC investigation on an account and output a HITL SAR brief
argument-hint: <ACCOUNT_ID> [days]
---
Run a full AML/KYC investigation on account $ARGUMENTS and output a HITL SAR brief.

1. Use `txn-analyzer-agent` to analyze the account (default 30 days) for structuring, velocity, mule and round-tripping patterns.
2. Use `sanctions-screen-agent` to screen every counterparty against `data/sanctions_list.csv`.
3. Use `sar-drafter-agent` to produce the structured SAR JSON + 5Ws narrative, citing only verified `txn_id`s.
4. Output: risk score, anomalies (txn_id + timestamp), sanctions hits, SAR draft, and the line `requires_compliance_hitl = True`.

Never file the SAR or freeze the account. Mask all PANs/IBANs/Aadhaar/SSN in anything you display.
