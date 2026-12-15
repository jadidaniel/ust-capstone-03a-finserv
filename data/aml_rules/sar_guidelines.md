# SAR Narrative Guidelines (synthetic internal policy)

A Suspicious Activity Report narrative must answer the **5Ws** in factual, neutral language.

1. **Who** - the account and counterparties involved. Use account IDs and masked identifiers only.
2. **What** - the suspicious activity: typology, number of transactions, total amount.
3. **When** - first and last timestamp of the activity (exact, from the ledger).
4. **Where** - channels, branches, and countries involved.
5. **Why** - why the activity is suspicious: the typology rule that fired and how it deviates from normal activity.

## Rules
- Cite the exact `txn_id` for every transaction referenced. Never reference an ID not present in the ledger.
- Amounts must match the ledger exactly. Do not round or estimate.
- Do not state conclusions of guilt; describe facts and indicators.
- Do not "tip off" the subject; never record that the customer was notified.
- Never write that the SAR has been filed or an account frozen. Filing/freezing needs Compliance Officer approval.
- Mask PANs, IBANs, Aadhaar, SSN and other identifiers (data minimisation - PCI-DSS, RBI FREE-AI).

## Typology reference
- **Structuring/smurfing**: repeated cash deposits just below the reporting threshold (USD 10,000 / INR 50,000).
- **Rapid velocity**: unusually many transactions inside a 24h window.
- **Mule pass-through**: funds from many senders moved out almost immediately.
- **Round-tripping**: funds sent to a counterparty and returned in a similar amount within days.
