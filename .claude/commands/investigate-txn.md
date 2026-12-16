Run a full AML/KYC investigation on account $ARGUMENTS and output a HITL SAR brief.

Steps:
1. Use the `aml-typology-check` skill on account $ARGUMENTS. Report every finding with its `txn_id` and `timestamp`.
2. Screen every counterparty in those transactions against `data/sanctions_list.csv` (fuzzy match, threshold 0.85). Report match scores.
3. Draft the SAR narrative with the `sar-narrative-drafter` skill. Cite only `txn_id`s that appeared in steps 1 and 2.
4. Mask every PAN, IBAN, SSN and Aadhaar number before it appears in output. Never print a full card number.
5. End with the line `requires_compliance_hitl = True`. Never file a SAR or freeze an account.

Output: a short HITL brief with sections Summary, Findings, Sanctions screen, Draft SAR, and Open questions for the Compliance Officer.
