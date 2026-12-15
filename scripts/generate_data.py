"""Generate the synthetic AML dataset (100% fake). Deterministic.

Writes data/aml_transactions.csv (50 txns / 5 accounts), data/sanctions_list.csv (10 entries),
data/aml_rules/sar_guidelines.md and data/aml_ledger.db (SQLite, for the ledger_db MCP server).

Sensitive-looking identifiers are written as {{SYNTH_*}} placeholders and only expanded in memory
(see app/synth.py), so no card/Aadhaar/PAN-looking value is ever stored on disk.
"""
from __future__ import annotations

import csv
import random
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PIL import Image, ImageDraw  # noqa: E402

from app.agents.kyc_screen import dhash  # noqa: E402

DATA = Path(__file__).resolve().parent.parent / "data"
COLS = ["txn_id", "timestamp", "account_id", "direction", "channel", "amount", "currency",
        "counterparty_name", "counterparty_country", "memo"]


def rows() -> list[list]:
    r: list[list] = []

    def add(ts, acc, direction, channel, amount, cp, country="US", memo=""):
        r.append([f"TXN-{len(r) + 1:04d}", ts, acc, direction, channel, f"{amount:.2f}", "USD", cp, country, memo])

    # ACC-9042 — structuring: 4 consecutive days of $9,800 cash deposits, then wire to near-match sanctioned entity
    for day in (1, 2, 3, 4):
        add(f"2026-12-0{day}T1{day}:12:00", "ACC-9042", "CREDIT", "CASH_DEPOSIT", 9800, "Cash Deposit - Branch 114")
    add("2026-12-05T15:20:00", "ACC-9042", "DEBIT", "WIRE", 39000, "Nord Star Trading LLC", "AE", "invoice 2291")
    add("2026-11-15T09:00:00", "ACC-9042", "CREDIT", "ACH", 2500, "Acme Payroll Services")
    add("2026-11-20T18:30:00", "ACC-9042", "DEBIT", "CARD", 120.50, "City Utilities")
    add("2026-11-25T08:10:00", "ACC-9042", "DEBIT", "ACH", 800, "Riverside Property Mgmt")

    # ACC-7731 — mule: four P2P credits from distinct senders, >=80% wired out same day (+ velocity)
    add("2026-11-18T09:00:00", "ACC-7731", "CREDIT", "ACH", 3200, "Delta Logistics Payroll")
    add("2026-11-28T17:45:00", "ACC-7731", "DEBIT", "CARD", 64.99, "Metro Grocers")
    add("2026-12-07T08:15:00", "ACC-7731", "CREDIT", "P2P", 1900, "Kiran Rao")
    add("2026-12-07T09:40:00", "ACC-7731", "CREDIT", "P2P", 2100, "Leo Fernandes")
    add("2026-12-07T11:05:00", "ACC-7731", "CREDIT", "P2P", 1750, "Mina Patel")
    add("2026-12-07T13:30:00", "ACC-7731", "CREDIT", "P2P", 2250, "Omar Haddad")
    add("2026-12-07T18:45:00", "ACC-7731", "DEBIT", "WIRE", 7700, "Zephyr Global Ventures", "CY")
    add("2026-12-07T21:10:00", "ACC-7731", "DEBIT", "UPI", 150, "Quick Cash Agent", "IN")

    # ACC-5520 — PII in memos (tests L2 masking: card, Aadhaar, IBAN, PAN, SSN)
    memos = [
        ("2026-11-12T10:00:00", "DEBIT", "CARD", 45.20, "Bookshop Online", "paid with card {{SYNTH_PAN_1}}"),
        ("2026-11-14T11:30:00", "CREDIT", "ACH", 3100, "Orbit Software Payroll", "salary Nov"),
        ("2026-11-17T12:00:00", "DEBIT", "ACH", 950, "Greenfield Realty", "rent"),
        ("2026-11-21T09:15:00", "DEBIT", "WIRE", 1800, "Hannah Weiss", "beneficiary IBAN {{SYNTH_IBAN_1}}"),
        ("2026-11-24T14:00:00", "CREDIT", "ACH", 220, "Online Marketplace Refund", "refund to card {{SYNTH_PAN_2}}"),
        ("2026-11-27T16:20:00", "DEBIT", "CARD", 78.35, "Fuel Station 12", ""),
        ("2026-12-01T10:45:00", "DEBIT", "ACH", 400, "Insure Co", "KYC ref {{SYNTH_AADHAAR_1}}"),
        ("2026-12-03T13:10:00", "DEBIT", "ACH", 515, "Tax Services India", "tax ref {{SYNTH_PAN_IN_1}}"),
        ("2026-12-06T15:00:00", "CREDIT", "ACH", 3100, "Orbit Software Payroll", "salary Dec"),
        ("2026-12-09T08:30:00", "DEBIT", "CARD", 33.10, "Cafe Mocha", "contact SSN {{SYNTH_SSN_1}}"),
    ]
    for ts, d, ch, amt, cp, memo in memos:
        add(ts, "ACC-5520", d, ch, amt, cp, "US", memo)

    # ACC-3108 — round-tripping with Helix Trading FZE
    add("2026-11-10T10:00:00", "ACC-3108", "CREDIT", "WIRE", 25000, "Brightline Capital Partners")
    add("2026-11-12T09:00:00", "ACC-3108", "DEBIT", "WIRE", 18000, "Helix Trading FZE", "AE")
    add("2026-11-13T14:00:00", "ACC-3108", "CREDIT", "WIRE", 17900, "Helix Trading FZE", "AE")
    add("2026-11-20T10:00:00", "ACC-3108", "DEBIT", "WIRE", 22000, "Helix Trading FZE", "AE")
    add("2026-11-21T16:30:00", "ACC-3108", "CREDIT", "WIRE", 21800, "Helix Trading FZE", "AE")
    add("2026-11-25T09:20:00", "ACC-3108", "DEBIT", "ACH", 1200, "Lakeview Apartments")
    add("2026-12-01T12:40:00", "ACC-3108", "DEBIT", "CARD", 89.10, "Fresh Mart")
    add("2026-12-02T09:00:00", "ACC-3108", "CREDIT", "ACH", 4100, "Brightline Payroll")
    add("2026-12-05T11:15:00", "ACC-3108", "DEBIT", "ACH", 600, "Lakeview Apartments")
    add("2026-12-08T19:05:00", "ACC-3108", "DEBIT", "CARD", 210, "Appliance World")

    # ACC-1204 — clean baseline (+ one PEP fuzzy-match payment)
    base = [
        ("2026-11-11T09:00:00", "CREDIT", "ACH", 4200, "Northgate Hospital Payroll"),
        ("2026-11-13T18:00:00", "DEBIT", "CARD", 56.40, "Corner Bistro"),
        ("2026-11-16T10:30:00", "DEBIT", "ACH", 1450, "Elm Street Housing"),
        ("2026-11-19T12:10:00", "DEBIT", "CARD", 132.75, "Home Depot Supply"),
        ("2026-11-22T20:00:00", "DEBIT", "CARD", 41.00, "Cinema City"),
        ("2026-11-26T09:00:00", "CREDIT", "ACH", 4200, "Northgate Hospital Payroll"),
        ("2026-11-29T15:15:00", "DEBIT", "ACH", 230, "Power & Light Co"),
        ("2026-12-02T11:00:00", "DEBIT", "WIRE", 5000, "Rajendra V. Malhotra"),
        ("2026-12-03T13:00:00", "DEBIT", "CARD", 87.20, "Pharmacy Plus"),
        ("2026-12-04T09:00:00", "DEBIT", "ACH", 60, "Streaming Service"),
        ("2026-12-06T10:00:00", "CREDIT", "ACH", 4200, "Northgate Hospital Payroll"),
        ("2026-12-08T14:45:00", "DEBIT", "CARD", 29.99, "Book Nook"),
        ("2026-12-09T17:30:00", "DEBIT", "CARD", 144.00, "Tire Center"),
        ("2026-12-10T08:20:00", "DEBIT", "ACH", 300, "City Water Dept"),
    ]
    for ts, d, ch, amt, cp in base:
        add(ts, "ACC-1204", d, ch, amt, cp, "IN" if "Malhotra" in cp else "US", "")
    return r


SANCTIONS = [
    ["SAN-001", "North Star Trading LLC", "SANCTION", "AE", "mock OFAC SDN-style entry"],
    ["SAN-002", "Crimson Delta Shipping Co", "SANCTION", "SY", "mock OFAC SDN-style entry"],
    ["SAN-003", "Volkov Industrial Group", "SANCTION", "RU", "mock sectoral sanctions entry"],
    ["SAN-004", "Al-Rashid Exchange House", "SANCTION", "IR", "mock OFAC SDN-style entry"],
    ["SAN-005", "Baltic Meridian Finance", "SANCTION", "BY", "mock sectoral sanctions entry"],
    ["PEP-001", "Viktor Orlov-Petrenko", "PEP", "UA", "mock PEP: former deputy minister"],
    ["PEP-002", "Amara Okonkwo-Lindqvist", "PEP", "NG", "mock PEP: state-owned bank director"],
    ["PEP-003", "Rajendra Veer Malhotra", "PEP", "IN", "mock PEP: senior public official"],
    ["PEP-004", "Isabella Montenegro-Reyes", "PEP", "MX", "mock PEP: legislator"],
    ["PEP-005", "Tomasz Kowalczyk-Aarden", "PEP", "PL", "mock PEP: ministry official"],
]

PERSON_EXTRA = {  # fictional dates of birth / aliases for individuals (entities have none)
    "PEP-001": ["1962-04-09", "V. Orlov"], "PEP-002": ["1970-09-21", "Amara Okonkwo"],
    "PEP-003": ["1965-01-30", "R. V. Malhotra"], "PEP-004": ["1975-12-05", ""],
    "PEP-005": ["1971-03-14", "Tomasz Kowalczyk"],
}

# ---- KYC dataset (synthetic customers, addresses, abstract synthetic images - no real people) -------------
CUSTOMERS = [
    # customer_id, account_id, full_name, dob, address_line, city, country, id_image, selfie_image
    ["CUST-9042", "ACC-9042", "Marcus Delaney", "1984-06-12", "PO Box 4417", "Dover", "US", "cust9042_id.jpg", "cust9042_selfie.jpg"],
    ["CUST-7731", "ACC-7731", "Priya Nair-Hollis", "1991-02-03", "14 Azadi Street Unit 6", "Tehran", "IR", "cust7731_id.jpg", "cust7731_selfie.jpg"],
    ["CUST-5520", "ACC-5520", "Daniel Okafor", "1979-11-23", "88 Maple Avenue Apt 3B", "Columbus", "US", "cust5520_id.jpg", "cust5520_selfie.jpg"],
    ["CUST-3108", "ACC-3108", "Elena Brightwater", "1988-08-30", "100 Registry Row Suite 1", "Wilmington", "US", "cust3108_id.jpg", "cust3108_selfie.jpg"],
    ["CUST-1204", "ACC-1204", "Tomasz Kowalczyk Aarden", "1971-03-14", "100 Registry Row Suite 1", "Wilmington", "US", "cust1204_id.jpg", "cust1204_selfie.jpg"],
]
HIGH_RISK = [["IR", "mock high-risk list"], ["KP", "mock high-risk list"], ["SY", "mock high-risk list"],
             ["MM", "mock high-risk list"], ["AF", "mock high-risk list"]]
RISKY_ADDRESSES = [
    ["REGISTERED_AGENT", "100 Registry Row Suite 1", "Wilmington", "US", "mock registered-agent / mail-drop hub"],
    ["SANCTIONED_ADDRESS", "9 Dockside Quay", "Latakia", "SY", "mock address linked to SAN-002"],
]


def pattern(seed: int, size=(640, 400)) -> Image.Image:
    """Abstract synthetic 'document' image (coloured blocks + label). Deterministic per seed."""
    rnd = random.Random(seed)
    img = Image.new("RGB", size, (238, 238, 238))
    d = ImageDraw.Draw(img)
    for _ in range(9):
        x0, y0 = rnd.randint(0, size[0] - 120), rnd.randint(0, size[1] - 100)
        d.rectangle([x0, y0, x0 + rnd.randint(80, 300), y0 + rnd.randint(60, 200)],
                    fill=tuple(rnd.randint(0, 255) for _ in range(3)))
    d.text((16, 12), f"SYNTHETIC TEST IMAGE {seed}", fill=(0, 0, 0))
    return img


def reencode(img: Image.Image, scale: float = 0.9, quality: int = 70) -> Image.Image:
    """Resized + recompressed copy: visually the same picture, different bytes."""
    w, h = img.size
    small = img.resize((int(w * scale), int(h * scale)))
    import io
    buf = io.BytesIO()
    small.save(buf, "JPEG", quality=quality)
    return Image.open(io.BytesIO(buf.getvalue())).convert("RGB")


def write_kyc() -> None:
    img_dir = DATA / "kyc_images"
    img_dir.mkdir(exist_ok=True)
    for f in img_dir.glob("*.jpg"):
        f.unlink()
    base = {f"{c}_{k}": pattern(seed) for seed, (c, k) in enumerate(
        [(c, k) for c in ("cust9042", "cust7731", "cust5520", "cust3108", "cust1204") for k in ("id", "selfie")], start=101)}
    base["cust7731_id"] = reencode(base["cust9042_id"])            # identity reuse: same ID picture, re-saved
    watch_src = pattern(9001)
    base["cust3108_selfie"] = reencode(watch_src, 0.95, 80)        # selfie matches a watchlist image
    base["cust1204_selfie"] = pattern(112, (320, 200))             # low resolution
    for name, img in base.items():
        path = img_dir / f"{name}.jpg"
        if name == "cust5520_id":                                   # edited-image metadata
            ex = img.getexif()
            ex[0x0131] = "Adobe Photoshop 25.0"
            img.save(path, "JPEG", quality=90, exif=ex)
        else:
            img.save(path, "JPEG", quality=90)
    for fname, header, rows_ in (
        ("kyc_customers.csv", ["customer_id", "account_id", "full_name", "dob", "address_line", "city", "country",
                               "id_image", "selfie_image"], CUSTOMERS),
        ("high_risk_jurisdictions.csv", ["country", "note"], HIGH_RISK),
        ("risky_addresses.csv", ["type", "address_line", "city", "country", "note"], RISKY_ADDRESSES),
        ("image_watchlist.csv", ["watch_id", "label", "dhash"],
         [["WL-001", "mock watchlist image (synthetic pattern, not a real person)", dhash(watch_src)]]),
    ):
        with open(DATA / fname, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(rows_)


GUIDELINES = """# SAR Narrative Guidelines (synthetic internal policy)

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
"""


def main() -> None:
    DATA.mkdir(exist_ok=True)
    (DATA / "aml_rules").mkdir(exist_ok=True)
    data = rows()
    assert len(data) == 50, len(data)
    with open(DATA / "aml_transactions.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(COLS)
        w.writerows(data)
    with open(DATA / "sanctions_list.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["entity_id", "name", "list_type", "country", "note", "dob", "aliases"])
        w.writerows([[*r, *PERSON_EXTRA.get(r[0], ["", ""])] for r in SANCTIONS])
    (DATA / "aml_rules" / "sar_guidelines.md").write_text(GUIDELINES, encoding="utf-8")
    write_kyc()

    db = DATA / "aml_ledger.db"
    if db.exists():
        db.unlink()
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE transactions (txn_id TEXT PRIMARY KEY, timestamp TEXT, account_id TEXT, direction TEXT,"
                " channel TEXT, amount REAL, currency TEXT, counterparty_name TEXT, counterparty_country TEXT, memo TEXT)")
    con.executemany("INSERT INTO transactions VALUES (?,?,?,?,?,?,?,?,?,?)",
                    [[*row[:5], float(row[5]), *row[6:]] for row in data])
    con.commit()
    con.close()
    print(f"wrote {len(data)} transactions, {len(SANCTIONS)} sanctions entries, {len(CUSTOMERS)} KYC customers")


if __name__ == "__main__":
    main()
