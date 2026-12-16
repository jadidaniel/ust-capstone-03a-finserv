# SAR Narrative Guidelines (5Ws)

Internal drafting rules for the FinServ capstone. This is synthetic training guidance, not legal advice. Your compliance officer and the regulator's current instructions always take priority.

A SAR narrative is a DRAFT for human review. A compliance officer decides whether to file and owns the final text.

## 1. Core rules
1. **Cite every fact.** Each statement about a transaction ends with its `txn_id` in square brackets, for example `[TXN-0041]` or a range `[TXN-0041 to TXN-0044]`. No `txn_id`, no claim.
2. **Use only supplied data.** Never invent amounts, dates, locations, relationships, or motives. Put gaps under "Information gaps".
3. **Describe behavior, not guilt.** Write "pattern consistent with structuring", not "committed fraud" or "is a money launderer".
4. **No sensitive identifiers.** Refer to people and accounts by internal ID (`ACC-9042`, `CP-8801`). Never write SSN, Aadhaar, PAN, passport, driver's license, card numbers, or patient records. Masked placeholders such as `[REDACTED-CARD]` are fine.
5. **No tipping off.** Never suggest telling the subject about the report or the review.
6. **Never state that anything has been filed.**
7. **Recompute figures.** Totals, counts, and date ranges come from the raw rows, not from earlier summaries.

## 2. Structure

**Summary line:** activity type, total amount and currency, date range, number of transactions, with citations.

**Who**
- Subject account(s) and any counterparties, by internal ID.
- Account type, relationship to the bank, account opening date, and expected activity, if known.

**What**
- The behavior observed: transaction types, amounts, channels, frequency.
- The pattern with figures, for example "four cash deposits of USD 9,800 totaling USD 39,200 [TXN-0041 to TXN-0044]".
- Comparison to the customer's normal activity, when profile or history data exists.

**When**
- First and last transaction, duration, and notable timing such as consecutive days or funds leaving shortly after arriving. Use ISO dates (`YYYY-MM-DD`).

**Where**
- Branches, channels, cities, and countries, including any cross-border leg.

**Why suspicious**
- Link facts to red flags below, each with `txn_id` citations.
- Note any innocent explanation the data supports or that could not be confirmed.

**Information gaps and follow-up**
- Missing data: source of funds, KYC refresh, counterparty details, customer explanation.

If a W has no data, write "Not available in supplied data".

## 3. Red flags to look for
| Typology | Indicators |
|---|---|
| Structuring / smurfing | Repeated cash deposits just under a reporting threshold (for example USD 9,800 against USD 10,000); consecutive days; several branches; funds sent out soon after |
| Round-tripping | Money sent out and returned within days, similar amount (80% or more), no clear business purpose |
| Sanctions / PEP exposure | Counterparty name matches or closely resembles an entry on the sanctions or PEP list |
| Rapid movement | Large credits followed quickly by outgoing wires of nearly the same amount |
| Profile mismatch | Activity far above the customer's usual pattern |

A single red flag is not proof. Say what is observed and what is missing.

## 4. Style
- Third person, past tense, chronological where possible.
- Plain language. Spell out abbreviations on first use.
- Amounts with currency code, for example `USD 9,800.00`.
- Target 300 to 600 words unless the form requires otherwise.
- Label the output `DRAFT: for compliance officer review`.

## 5. Checklist before handing over
- [ ] Every cited `txn_id` exists in the data
- [ ] Totals and dates recomputed from raw rows
- [ ] No sensitive identifiers or unmasked card numbers
- [ ] No conclusion of guilt, no tipping-off language
- [ ] No uncited facts
- [ ] Gaps listed, not guessed

## 6. Worked example (synthetic)

> **DRAFT: for compliance officer review**
>
> **Summary:** Between 2026-03-02 and 2026-03-06, account ACC-9042 received four cash deposits of USD 9,800.00 each, totaling USD 39,200.00, followed by an outgoing wire of USD 38,500.00 [TXN-0041 to TXN-0045].
>
> **Who:** Account holder ACC-9042; wire recipient CP-8801 [TXN-0045].
>
> **What:** Four cash deposits, each below the USD 10,000 reporting threshold, were made on consecutive days [TXN-0041, TXN-0042, TXN-0043, TXN-0044]. One wire for USD 38,500.00 left the account the next day [TXN-0045].
>
> **When:** 2026-03-02 to 2026-03-06.
>
> **Where:** Branches BR-11, BR-12 and BR-13 [TXN-0041 to TXN-0044].
>
> **Why suspicious:** The pattern is consistent with structuring: repeated just-under-threshold cash deposits across several branches, with most funds sent out within a day of the last deposit. Other activity on the account is small retail spending [TXN-0046, TXN-0047, TXN-0049, TXN-0050].
>
> **Information gaps:** Source of the cash, purpose of the wire, and the customer's expected activity are not in the supplied data.
