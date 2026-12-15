"""TxnAnalyzerAgent — deterministic AML typology detection over the DuckDB ledger.
The LLM never detects anomalies; it only narrates what this module verified."""
from __future__ import annotations

from datetime import timedelta

from ..guardrails.auth import Principal
from ..guardrails.pii_vault import PIIVault
from ..ledger import Ledger
from ..schemas import Anomaly, Evidence

REPORTING_THRESHOLD = {"USD": 10_000.0, "EUR": 10_000.0, "INR": 50_000.0}
STRUCTURING_BAND = 0.80          # deposits in [80%, 100%) of the threshold
STRUCTURING_MIN_COUNT = 3
STRUCTURING_MAX_GAP_DAYS = 3
VELOCITY_MIN_TXNS_24H = 6
MULE_MIN_SENDERS = 3
MULE_PASS_THROUGH = 0.80
ROUNDTRIP_TOLERANCE = 0.02
ROUNDTRIP_WINDOW_H = 72
SEVERITY_POINTS = {"HIGH": 30, "MEDIUM": 15, "LOW": 5}


def _ev(row: dict, vault: PIIVault) -> Evidence:
    return Evidence(txn_id=row["txn_id"], timestamp=row["ts"].isoformat(), amount=float(row["amount"]),
                    currency=row["currency"], channel=row["channel"], counterparty=row["counterparty_name"],
                    memo=vault.redact(row["memo"] or "").text)


def _anomaly(kind, severity, desc, rows, vault) -> Anomaly:
    return Anomaly(type=kind, severity=severity, description=desc, txn_ids=[r["txn_id"] for r in rows],
                   evidence=[_ev(r, vault) for r in rows], total_amount=round(sum(float(r["amount"]) for r in rows), 2))


def detect_structuring(ledger: Ledger, principal: Principal, account_id: str, start, vault) -> list[Anomaly]:
    out = []
    for cur, thr in REPORTING_THRESHOLD.items():
        rows = ledger.sql(
            principal, account_id,
            "SELECT txn_id, ts, account_id, direction, channel, amount, currency, counterparty_name,"
            " counterparty_country, memo FROM txns WHERE account_id=? AND direction='CREDIT'"
            " AND channel='CASH_DEPOSIT' AND currency=? AND amount>=? AND amount<? AND ts>=? ORDER BY ts",
            [cur, thr * STRUCTURING_BAND, thr, start])
        cols = ["txn_id", "ts", "account_id", "direction", "channel", "amount", "currency",
                "counterparty_name", "counterparty_country", "memo"]
        deposits = [dict(zip(cols, r)) for r in rows]
        cluster: list[dict] = []
        for d in deposits + [None]:
            if d is not None and (not cluster or d["ts"] - cluster[-1]["ts"] <= timedelta(days=STRUCTURING_MAX_GAP_DAYS)):
                cluster.append(d)
                continue
            if len(cluster) >= STRUCTURING_MIN_COUNT:
                out.append(_anomaly(
                    "STRUCTURING", "HIGH",
                    f"{len(cluster)} cash deposits each just below the {cur} {thr:,.0f} reporting threshold within "
                    f"{(cluster[-1]['ts'] - cluster[0]['ts']).days + 1} days (structuring/smurfing indicator).",
                    cluster, vault))
            cluster = [d] if d is not None else []
    return out


def detect_velocity(ledger: Ledger, principal: Principal, account_id: str, start, vault) -> list[Anomaly]:
    rows = ledger.sql(
        principal, account_id,
        "SELECT txn_id, ts, COUNT(*) OVER (ORDER BY ts RANGE BETWEEN INTERVAL 24 HOUR PRECEDING AND CURRENT ROW) AS n"
        " FROM txns WHERE account_id=? AND ts>=? ORDER BY ts", [start])
    if not rows:
        return []
    best = max(rows, key=lambda r: r[2])
    if best[2] < VELOCITY_MIN_TXNS_24H:
        return []
    end_ts = best[1]
    window = [dict(zip(["txn_id", "ts", "account_id", "direction", "channel", "amount", "currency",
                        "counterparty_name", "counterparty_country", "memo"], r)) for r in ledger.sql(
        principal, account_id,
        "SELECT txn_id, ts, account_id, direction, channel, amount, currency, counterparty_name,"
        " counterparty_country, memo FROM txns WHERE account_id=? AND ts>? AND ts<=? ORDER BY ts",
        [end_ts - timedelta(hours=24), end_ts])]
    return [_anomaly("VELOCITY", "MEDIUM",
                     f"{len(window)} transactions inside a rolling 24-hour window (rapid velocity).", window, vault)]


def detect_mule(txns: list[dict], vault) -> list[Anomaly]:
    credits = [t for t in txns if t["direction"] == "CREDIT" and t["channel"] != "CASH_DEPOSIT"]
    out, i = [], 0
    while i < len(credits):
        group = [c for c in credits[i:] if c["ts"] - credits[i]["ts"] <= timedelta(hours=48)]
        senders = {c["counterparty_name"] for c in group}
        if len(senders) >= MULE_MIN_SENDERS:
            total_in = sum(float(c["amount"]) for c in group)
            last = group[-1]["ts"]
            outs = [t for t in txns if t["direction"] == "DEBIT" and group[0]["ts"] <= t["ts"] <= last + timedelta(hours=24)]
            if sum(float(o["amount"]) for o in outs) >= MULE_PASS_THROUGH * total_in:
                out.append(_anomaly(
                    "MULE_PASS_THROUGH", "HIGH",
                    f"Funds received from {len(senders)} distinct counterparties within 48h and >= "
                    f"{MULE_PASS_THROUGH:.0%} moved out within 24h (money-mule pass-through).", group + outs, vault))
                i += len(group)
                continue
        i += 1
    return out


def detect_round_trip(txns: list[dict], vault) -> list[Anomaly]:
    by_cp: dict[str, list[dict]] = {}
    for d in (t for t in txns if t["direction"] == "DEBIT" and t["channel"] in ("WIRE", "ACH", "P2P")):
        for c in txns:
            if (c["direction"] == "CREDIT" and c["counterparty_name"] == d["counterparty_name"]
                    and timedelta(0) < c["ts"] - d["ts"] <= timedelta(hours=ROUNDTRIP_WINDOW_H)
                    and abs(float(c["amount"]) - float(d["amount"])) <= ROUNDTRIP_TOLERANCE * float(d["amount"])):
                by_cp.setdefault(d["counterparty_name"], []).extend([d, c])
    return [_anomaly("ROUND_TRIPPING", "HIGH",
                     f"Funds sent to and returned from '{cp}' in near-identical amounts within {ROUNDTRIP_WINDOW_H}h "
                     f"({len(rows) // 2} round trip(s)).", sorted(rows, key=lambda r: r["ts"]), vault)
            for cp, rows in by_cp.items()]


def analyze(ledger: Ledger, principal: Principal, account_id: str, days: int, vault: PIIVault) -> dict:
    txns = ledger.fetch(principal, account_id, days)  # OBO + ReBAC enforced here
    start = ledger.as_of() - timedelta(days=days)
    anomalies = (detect_structuring(ledger, principal, account_id, start, vault)
                 + detect_velocity(ledger, principal, account_id, start, vault)
                 + detect_mule(txns, vault) + detect_round_trip(txns, vault))
    score = min(100, sum(SEVERITY_POINTS[a.severity] for a in anomalies))
    return {"anomalies": anomalies, "risk_score": score, "transactions_reviewed": len(txns),
            "counterparties": sorted({t["counterparty_name"] for t in txns if t["direction"] == "DEBIT"
                                      or t["channel"] != "CASH_DEPOSIT"})}
