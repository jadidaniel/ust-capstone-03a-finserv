# SAR Narrative Guidelines (5Ws)

Internal drafting rules for Suspicious Activity Report (SAR) narratives produced by the
investigation assistant. These are training guidelines for a synthetic capstone dataset,
not legal or regulatory advice. A human investigator reviews and files every SAR; the
assistant only drafts.

## 1. Purpose

The narrative is the part of the SAR that a reader at the financial intelligence unit
actually reads. It must let someone with no access to our systems understand **what
happened, why it is suspicious, and where the evidence is**, in plain language.

## 2. Structure

Write the narrative in this order:

1. **Opening summary** (2–3 sentences): the activity, the date range, the total amount, the
   suspected typology, and why the report is being filed.
2. **The 5Ws** (section 3), one paragraph each or one combined chronological section.
3. **Investigation steps**: what was reviewed (transactions, KYC file, sanctions screening,
   prior alerts) and what was found.
4. **Conclusion**: why the activity remains suspicious after review, and any action taken
   (account restriction, exit, continued monitoring). State facts only.
5. **Supporting records**: transaction IDs, alert IDs, case ID. The records are kept, not
   attached.

## 3. The 5Ws (plus How)

| Element | Answer | Examples from the synthetic dataset |
|---|---|---|
| **Who** | Subject(s): account ID, customer type, role (conductor, beneficiary, counterparty). Masked identifiers only. | `ACC-9042`, individual customer; counterparty `Synthetic Offshore Holdings Ltd` |
| **What** | Instruments and transaction types, amounts, totals, and the typology | 4 cash deposits of $9,800 (total $39,200) followed by a $37,500 outbound wire |
| **When** | Exact dates and times of each transaction and the overall date range; when the activity was detected | 2026-11-02 to 2026-11-06 |
| **Where** | Branches, channels, jurisdictions, counterparty countries | 4 different branches; wire to jurisdiction `AE` |
| **Why** | Why it is suspicious: the red flags and how they depart from the customer's expected profile | Each deposit sits just under the $10,000 cash reporting threshold; deposits split across branches; funds moved offshore within a day |
| **How** | The method: sequence of movements that achieved the result | Cash placed in sub-threshold amounts, then layered through an international wire |

## 4. Writing rules

1. **Facts, not conclusions about guilt.** Write "the activity is consistent with
   structuring", never "the customer is laundering money" or "the customer committed a crime".
2. **Be specific.** Give exact amounts, dates, counts and transaction IDs. Avoid "large",
   "several", "frequently" without numbers.
3. **Chronological order** for the activity description.
4. **Explain the red flag.** For every flag, say what the expected behaviour would be and how
   the observed activity differs.
5. **Plain language.** Define abbreviations on first use (for example, "currency transaction
   report (CTR)"). No internal system jargon or rule codes without explanation.
6. **Third person, past tense.**
7. **Only evidence that exists in the case file.** Every figure must trace to a record. If
   something is unknown, write "not known" rather than inferring it. Do not speculate about
   motives.
8. **No tipping off.** The narrative and any customer contact must never reveal that a SAR
   is being considered or filed.
9. **Length:** as long as needed to cover the 5Ws, usually 300–800 words.

## 5. Data protection rules (mandatory)

- Use **masked identifiers only** in drafts: account IDs, case IDs, transaction IDs.
- Never include full card numbers, government ID numbers (SSN, Aadhaar, PAN, passport or
  driver's licence numbers), or credentials. Card numbers appear as `[REDACTED_CARD]` or
  last-4 only where the investigator confirms it is required.
- Drafts are generated only through `app/llm_router.py` and pass the L1–L6 guardrails; the
  output carries the AI-generated label until a human investigator approves it.
- Filing a SAR is a human-in-the-loop action (L4.4): the assistant never files.

## 6. Common typologies and their red flags

| Typology | Red flags to describe |
|---|---|
| **Structuring** | Cash deposits or withdrawals just below the reporting threshold ($10,000 in the US), repeated over consecutive days |
| **Smurfing** | Structuring spread across several branches, ATMs or people to avoid detection |
| **Rapid movement / layering** | Funds leave the account soon after arrival, especially by international wire, with little other activity |
| **Sanctions / PEP exposure** | Counterparty name or alias matches a sanctions or PEP list entry; state the list, entry ID and match quality |
| **Funnel account** | Many cash deposits in different locations, followed by withdrawals or wires in one place |
| **Unusual card activity** | Card spend inconsistent with profile, rapid high-value purchases, refunds to a different instrument |

## 7. Checklist before handing to the investigator

- [ ] Opening summary states typology, date range and total
- [ ] All 5Ws (and How) are answered
- [ ] Every amount and date matches a transaction record
- [ ] Red flags explained against the expected customer profile
- [ ] No guilt language, no speculation, no tipping-off risk
- [ ] No unmasked PII or secrets; AI-generated label present
- [ ] Supporting transaction IDs listed

## 8. Example (synthetic)

> Between 2026-11-02 and 2026-11-05, account ACC-9042 (individual customer) received four cash
> deposits of $9,800 each, totalling $39,200, at four different branches (BR-NORTH-01,
> BR-EAST-04, BR-WEST-02, BR-SOUTH-07). Each deposit was $200 below the $10,000 currency
> transaction report (CTR) threshold. On 2026-11-06 the account sent a $37,500 international
> wire to Synthetic Offshore Holdings Ltd (jurisdiction AE), which matches entry SYN-SAN-002 on
> the institution's screening list. Over the previous two weeks the account showed only salary
> credits and routine card and bill payments, with no cash deposits. The pattern of
> sub-threshold cash deposits across multiple branches, followed by an offshore wire of most of
> the funds within one day, is consistent with structuring and layering. Supporting records:
> the four CASH_DEPOSIT transactions and the WIRE_OUT transaction for ACC-9042 in
> `data/aml_transactions.csv`.
