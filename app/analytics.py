"""AML analytics on DuckDB: structuring, pass-through, round-trip, volume spikes,
and sanctions / PEP screening.

Privacy: card numbers, other PII, and secrets in free-text fields are masked
BEFORE the data is loaded into DuckDB, so nothing downstream (UI, prompts,
findings) can contain them. The ``test_label`` column in the sample CSV is never
loaded, so detections cannot cheat by reading the answer key.

All results are alerts for human review, not conclusions about any person.
"""

from __future__ import annotations

import csv
import difflib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import duckdb

from app.guardrails.middleware import redact_pii, redact_secrets
from app.models import CaseFile, Finding

DEFAULT_THRESHOLDS: dict[str, float] = {"USD": 10_000.0, "INR": 50_000.0}
REQUIRED_COLUMNS = (
    "txn_id", "timestamp", "account_id", "counterparty_id", "counterparty_name",
    "amount", "currency", "direction", "channel", "branch", "narration",
)
_LEGAL_SUFFIXES = {"llc", "ltd", "limited", "inc", "corp", "co", "company", "plc", "fze", "gmbh", "pvt"}


def normalize_name(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9 ]+", " ", name.lower())
    return " ".join(t for t in cleaned.split() if t not in _LEGAL_SUFFIXES)


def name_similarity(a: str, b: str) -> float:
    na, nb = normalize_name(a), normalize_name(b)
    if not na or not nb:
        return 0.0
    if na == nb:
        return 1.0
    plain = difflib.SequenceMatcher(None, na, nb).ratio()
    sorted_tokens = difflib.SequenceMatcher(None, " ".join(sorted(na.split())), " ".join(sorted(nb.split()))).ratio()
    return max(plain, sorted_tokens)


def _money(cur: str, value: float) -> str:
    return f"{cur} {value:,.2f}"


def _iso_date(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d")


class AMLAnalyzer:
    def __init__(
        self,
        transactions_csv: str | Path,
        sanctions_csv: str | Path,
        *,
        thresholds: Mapping[str, float] | None = None,
        window_days: int = 7,
        near_ratio: float = 0.8,
        round_trip_days: int = 30,
        spike_z: float = 2.0,
        sanctions_cutoff: float = 0.88,
        face_screener: Any = None,
        watchlist_screener: Any = None,
    ) -> None:
        self.thresholds = dict(thresholds or DEFAULT_THRESHOLDS)
        self.window_days = int(window_days)
        self.near_ratio = float(near_ratio)
        self.round_trip_days = int(round_trip_days)
        self.spike_z = float(spike_z)
        self.sanctions_cutoff = float(sanctions_cutoff)
        self.face_screener = face_screener  # optional app.biometrics.FaceScreener
        self.watchlist_screener = watchlist_screener  # optional app.watchlist_search.WatchlistScreener
        self.con = duckdb.connect(":memory:")
        self.load_report: dict[str, int] = {"rows": 0, "skipped": 0, "masked_values": 0}
        self._load_transactions(Path(transactions_csv))
        self._sanctions = self._read_sanctions(Path(sanctions_csv))

    # ------------------------------------------------------------------ loading
    def _load_transactions(self, path: Path) -> None:
        self.con.execute(
            """CREATE TABLE txns (
                 txn_id VARCHAR, ts TIMESTAMP, account_id VARCHAR, counterparty_id VARCHAR,
                 counterparty_name VARCHAR, amount DOUBLE, currency VARCHAR, direction VARCHAR,
                 channel VARCHAR, branch VARCHAR, narration VARCHAR)"""
        )
        self.con.execute("CREATE TABLE thresholds (currency VARCHAR, threshold DOUBLE)")
        self.con.executemany("INSERT INTO thresholds VALUES (?, ?)", list(self.thresholds.items()))

        rows: list[tuple[Any, ...]] = []
        masked = skipped = 0
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            missing = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
            if missing:
                raise ValueError(f"transactions file is missing columns: {missing}")
            for r in reader:
                try:
                    ts = datetime.fromisoformat(r["timestamp"].strip().replace("Z", "+00:00"))
                    if ts.tzinfo is not None:
                        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
                    amount = float(r["amount"])
                    direction = r["direction"].strip().lower()
                    if direction not in {"credit", "debit"} or amount <= 0 or not r["txn_id"].strip():
                        raise ValueError("invalid row")
                except (ValueError, KeyError, AttributeError):
                    skipped += 1
                    continue
                clean: dict[str, str] = {}
                for col in ("narration", "counterparty_name"):
                    text, counts = redact_pii(r.get(col) or "")
                    text, n_secret = redact_secrets(text)
                    masked += sum(counts.values()) + n_secret
                    clean[col] = text
                rows.append((
                    r["txn_id"].strip(), ts, r["account_id"].strip(), r["counterparty_id"].strip(),
                    clean["counterparty_name"], amount, r["currency"].strip().upper(), direction,
                    r["channel"].strip().lower(), r["branch"].strip(), clean["narration"],
                ))
        self.con.executemany("INSERT INTO txns VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
        self.load_report = {"rows": len(rows), "skipped": skipped, "masked_values": masked}

    @staticmethod
    def _read_sanctions(path: Path) -> list[dict[str, str]]:
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            return [dict(r) for r in csv.DictReader(fh)]

    def close(self) -> None:
        self.con.close()

    # ------------------------------------------------------------------ helpers
    def _rows(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        cur = self.con.execute(sql, list(params)) if params else self.con.execute(sql)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def accounts(self) -> list[str]:
        return [r["account_id"] for r in self._rows("SELECT DISTINCT account_id FROM txns ORDER BY 1")]

    def transactions(self, txn_ids: Sequence[str]) -> list[dict[str, Any]]:
        ids = sorted(set(txn_ids))
        if not ids:
            return []
        marks = ",".join("?" for _ in ids)
        rows = self._rows(
            f"""SELECT txn_id, strftime(ts, '%Y-%m-%dT%H:%M:%SZ') AS timestamp, account_id, counterparty_id,
                       counterparty_name, amount, currency, direction, channel, branch, narration
                FROM txns WHERE txn_id IN ({marks}) ORDER BY ts, txn_id""",
            ids,
        )
        return rows

    def account_transactions(self, account_id: str) -> list[dict[str, Any]]:
        ids = [r["txn_id"] for r in self._rows("SELECT txn_id FROM txns WHERE account_id = ?", [account_id])]
        return self.transactions(ids)

    # ------------------------------------------------------------------ detectors
    def structuring(self, min_count: int = 3) -> list[Finding]:
        w = self.window_days
        sql = f"""
        WITH near AS (
          SELECT t.txn_id, t.account_id, t.currency, t.ts, t.amount, t.branch, th.threshold
          FROM txns t JOIN thresholds th ON th.currency = t.currency
          WHERE t.direction = 'credit' AND t.channel = 'cash_deposit'
            AND t.amount >= th.threshold * {self.near_ratio} AND t.amount < th.threshold
        ), win AS (
          SELECT a.account_id, a.currency, a.txn_id AS anchor_id, MAX(a.threshold) AS threshold,
                 COUNT(*) AS n, SUM(b.amount) AS total, MIN(b.amount) AS min_amt, MAX(b.amount) AS max_amt,
                 COUNT(DISTINCT b.branch) AS branches, COUNT(DISTINCT CAST(b.ts AS DATE)) AS days,
                 MIN(b.ts) AS first_ts, MAX(b.ts) AS last_ts,
                 list(b.txn_id ORDER BY b.ts, b.txn_id) AS txn_ids
          FROM near a JOIN near b
            ON b.account_id = a.account_id AND b.currency = a.currency
           AND b.ts <= a.ts AND b.ts > a.ts - INTERVAL {w} DAY
          GROUP BY a.account_id, a.currency, a.txn_id
        )
        SELECT * FROM win
        WHERE n >= ? AND total >= threshold
        QUALIFY ROW_NUMBER() OVER (
          PARTITION BY account_id, currency ORDER BY n DESC, total DESC, last_ts DESC) = 1
        ORDER BY account_id
        """
        findings: list[Finding] = []
        for r in self._rows(sql, [min_count]):
            n, total, thr, cur = int(r["n"]), float(r["total"]), float(r["threshold"]), r["currency"]
            ratio = total / thr
            similar = (r["max_amt"] - r["min_amt"]) <= 0.02 * r["max_amt"]
            score = (
                min(25, 10 + 5 * (n - 3))
                + (25 if ratio >= 3 else 15 if ratio >= 2 else 5)
                + (15 if r["branches"] > 1 else 0)
                + (15 if r["days"] >= 3 else 0)
                + (10 if similar else 0)
            )
            summary = (
                f"{n} cash deposits between {_money(cur, r['min_amt'])} and {_money(cur, r['max_amt'])}, "
                f"each below the {_money(cur, thr)} reporting threshold, totaled {_money(cur, total)} "
                f"over {int(r['days'])} calendar day(s) from {_iso_date(r['first_ts'])} to {_iso_date(r['last_ts'])}"
            )
            findings.append(Finding(
                f"STRUCTURING-{r['account_id']}-1", "STRUCTURING", r["account_id"], min(100, score), summary,
                tuple(r["txn_ids"]),
                {"currency": cur, "threshold": thr, "count": n, "total": total, "days": int(r["days"]),
                 "branches": int(r["branches"]), "first": _iso_date(r["first_ts"]), "last": _iso_date(r["last_ts"])},
            ))
        return findings

    def pass_through(self) -> list[Finding]:
        w = self.window_days
        sql = f"""
        WITH deb AS (
          SELECT t.txn_id, t.account_id, t.currency, t.ts, t.amount, t.channel, t.counterparty_id
          FROM txns t JOIN thresholds th ON th.currency = t.currency
          WHERE t.direction = 'debit' AND t.channel IN ('wire', 'ach') AND t.amount >= th.threshold * 0.5
        ), cr AS (
          SELECT txn_id, account_id, currency, ts, amount, channel FROM txns WHERE direction = 'credit'
        )
        SELECT d.account_id, d.currency, d.txn_id AS debit_id, d.amount AS debit_amt, d.ts AS debit_ts,
               d.channel AS debit_channel, d.counterparty_id AS debit_cp,
               SUM(c.amount) AS credit_total, COUNT(*) AS credit_n, MAX(c.ts) AS last_credit_ts,
               MIN(c.ts) AS first_credit_ts,
               SUM(CASE WHEN c.channel = 'cash_deposit' THEN c.amount ELSE 0 END) AS cash_total,
               list(c.txn_id ORDER BY c.ts, c.txn_id) AS credit_ids
        FROM deb d JOIN cr c
          ON c.account_id = d.account_id AND c.currency = d.currency
         AND c.ts <= d.ts AND c.ts > d.ts - INTERVAL {w} DAY
        GROUP BY d.account_id, d.currency, d.txn_id, d.amount, d.ts, d.channel, d.counterparty_id
        HAVING d.amount >= 0.8 * SUM(c.amount) AND d.amount <= 1.1 * SUM(c.amount)
        ORDER BY d.account_id, d.ts
        """
        out: list[Finding] = []
        for i, r in enumerate(self._rows(sql), start=1):
            cur, debit, credits = r["currency"], float(r["debit_amt"]), float(r["credit_total"])
            ratio = debit / credits
            delay_days = (r["debit_ts"] - r["last_credit_ts"]).total_seconds() / 86400
            score = 40 + (20 if ratio >= 0.9 else 0) + (20 if delay_days <= 2 else 0) + (10 if r["cash_total"] > 0 else 0)
            summary = (
                f"An outgoing {r['debit_channel']} of {_money(cur, debit)} to {r['debit_cp']} on {_iso_date(r['debit_ts'])} "
                f"equaled {ratio * 100:.0f}% of the {_money(cur, credits)} credited in the preceding {self.window_days} days "
                f"({int(r['credit_n'])} credits, of which {_money(cur, float(r['cash_total']))} was cash)"
            )
            out.append(Finding(
                f"PASS_THROUGH-{r['account_id']}-{i}", "PASS_THROUGH", r["account_id"], min(100, score), summary,
                tuple(list(r["credit_ids"]) + [r["debit_id"]]),
                {"currency": cur, "debit": debit, "credits": credits, "ratio": round(ratio, 3),
                 "delay_days": round(delay_days, 2), "debit_id": r["debit_id"]},
            ))
        return out

    def round_trips(self) -> list[Finding]:
        sql = f"""
        SELECT d.account_id, d.currency, d.counterparty_id, d.txn_id AS out_id, d.amount AS out_amt, d.ts AS out_ts,
               c.txn_id AS back_id, c.amount AS back_amt, c.ts AS back_ts
        FROM txns d
        JOIN txns c ON c.account_id = d.account_id AND c.counterparty_id = d.counterparty_id
                   AND c.currency = d.currency AND c.direction = 'credit'
                   AND c.ts > d.ts AND c.ts <= d.ts + INTERVAL {self.round_trip_days} DAY
        JOIN thresholds th ON th.currency = d.currency
        WHERE d.direction = 'debit' AND d.counterparty_id <> 'CASH'
          AND d.amount >= th.threshold * 0.5
          AND c.amount >= 0.8 * d.amount AND c.amount <= 1.05 * d.amount
        ORDER BY d.account_id, d.ts
        """
        out: list[Finding] = []
        for i, r in enumerate(self._rows(sql), start=1):
            cur, sent, back = r["currency"], float(r["out_amt"]), float(r["back_amt"])
            ratio = back / sent
            days = (r["back_ts"] - r["out_ts"]).total_seconds() / 86400
            score = 30 + (25 if ratio >= 0.95 else 10) + (20 if days <= 3 else 10 if days <= 7 else 0) \
                + (10 if sent % 100 == 0 and back % 100 == 0 else 0)
            summary = (
                f"{_money(cur, sent)} was sent to counterparty {r['counterparty_id']} on {_iso_date(r['out_ts'])} and "
                f"{_money(cur, back)} ({ratio * 100:.0f}% of the amount sent) returned from the same counterparty on "
                f"{_iso_date(r['back_ts'])}"
            )
            out.append(Finding(
                f"ROUND_TRIP-{r['account_id']}-{i}", "ROUND_TRIP", r["account_id"], min(100, score), summary,
                (r["out_id"], r["back_id"]),
                {"currency": cur, "sent": sent, "returned": back, "ratio": round(ratio, 3),
                 "days": round(days, 2), "counterparty_id": r["counterparty_id"]},
            ))
        return out

    def volume_spikes(self) -> list[Finding]:
        sql = f"""
        WITH daily AS (
          SELECT account_id, currency, CAST(ts AS DATE) AS dt, SUM(amount) AS vol, COUNT(*) AS n,
                 list(txn_id ORDER BY ts, txn_id) AS txn_ids
          FROM txns GROUP BY account_id, currency, CAST(ts AS DATE)
        ), z AS (
          SELECT *, AVG(vol) OVER (PARTITION BY account_id, currency) AS mu,
                 STDDEV_POP(vol) OVER (PARTITION BY account_id, currency) AS sd,
                 COUNT(*) OVER (PARTITION BY account_id, currency) AS days_n
          FROM daily
        )
        SELECT z.account_id, z.currency, z.dt, z.vol, z.n, z.txn_ids, z.mu,
               (z.vol - z.mu) / z.sd AS zscore, th.threshold
        FROM z JOIN thresholds th ON th.currency = z.currency
        WHERE z.sd > 0 AND z.days_n >= 5 AND (z.vol - z.mu) / z.sd >= {self.spike_z}
          AND z.vol >= th.threshold * 0.5
        ORDER BY zscore DESC
        """
        out: list[Finding] = []
        for i, r in enumerate(self._rows(sql), start=1):
            cur, vol, z = r["currency"], float(r["vol"]), float(r["zscore"])
            score = int(min(60, 20 + 10 * z))
            summary = (
                f"Activity on {r['dt']} totaled {_money(cur, vol)} across {int(r['n'])} transaction(s), "
                f"{z:.1f} standard deviations above the account's average daily volume of {_money(cur, float(r['mu']))}"
            )
            out.append(Finding(
                f"VOLUME_SPIKE-{r['account_id']}-{i}", "VOLUME_SPIKE", r["account_id"], score, summary,
                tuple(r["txn_ids"]),
                {"currency": cur, "volume": vol, "z": round(z, 2), "day": str(r["dt"])},
            ))
        return out

    def sanctions_screen(self) -> list[Finding]:
        rows = self._rows(
            """SELECT account_id, counterparty_id, counterparty_name, currency,
                      list(txn_id ORDER BY ts, txn_id) AS txn_ids, SUM(amount) AS total
               FROM txns WHERE counterparty_id <> 'CASH'
               GROUP BY account_id, counterparty_id, counterparty_name, currency"""
        )
        out: list[Finding] = []
        for r in rows:
            best, best_sim = None, 0.0
            for entry in self._sanctions:
                sim = name_similarity(r["counterparty_name"], entry["name"])
                if sim > best_sim:
                    best, best_sim = entry, sim
            if best is None or best_sim < self.sanctions_cutoff:
                continue
            exact = best_sim >= 0.999
            score = 100 if exact else 60 + int((best_sim - self.sanctions_cutoff) * 100)
            kind = "exact" if exact else "possible"
            summary = (
                f"Counterparty {r['counterparty_id']} ({r['counterparty_name']}) is a {kind} name match "
                f"(similarity {best_sim:.2f}) to {best['entity_type']} list entry {best['entity_id']} "
                f"({best['name']}); the account sent or received {_money(r['currency'], float(r['total']))} with it"
            )
            out.append(Finding(
                f"SANCTIONS-{r['account_id']}-{r['counterparty_id']}", "SANCTIONS", r["account_id"], min(100, score),
                summary, tuple(r["txn_ids"]),
                {"entity_id": best["entity_id"], "entity_type": best["entity_type"], "match": kind,
                 "similarity": round(best_sim, 3), "counterparty_id": r["counterparty_id"]},
            ))
        return out

    # ------------------------------------------------------------------ rollups
    def all_findings(self) -> list[Finding]:
        found = (
            self.structuring() + self.pass_through() + self.round_trips()
            + self.volume_spikes() + self.sanctions_screen()
        )
        return sorted(found, key=lambda f: (-f.score, f.account_id, f.finding_id))

    def account_risk(self) -> list[dict[str, Any]]:
        by_acct: dict[str, list[Finding]] = {a: [] for a in self.accounts()}
        for f in self.all_findings():
            by_acct.setdefault(f.account_id, []).append(f)
        rows = []
        for acct, fs in by_acct.items():
            top = max((f.score for f in fs), default=0)
            kinds = {f.typology for f in fs}
            risk = min(100, top + (10 if len(kinds) > 1 else 0))
            rows.append({"account_id": acct, "risk_score": risk, "alerts": len(fs),
                         "typologies": ", ".join(sorted(kinds)) or "none"})
        # Ties on risk score are broken by alert count, then by number of distinct typologies.
        return sorted(rows, key=lambda r: (
            -r["risk_score"], -r["alerts"],
            -(0 if r["typologies"] == "none" else len(r["typologies"].split(", "))), r["account_id"]))

    def overview(self) -> dict[str, Any]:
        total = self._rows("SELECT COUNT(*) AS n, COUNT(DISTINCT account_id) AS a FROM txns")[0]
        return {"transactions": int(total["n"]), "accounts": int(total["a"]), **self.load_report,
                "sanctions_entries": len(self._sanctions)}

    def build_case(self, account_id: str) -> CaseFile:
        findings = [f for f in self.all_findings() if f.account_id == account_id]
        ids = sorted({t for f in findings for t in f.txn_ids})
        prof = self._rows(
            """SELECT COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts,
                      SUM(CASE WHEN direction = 'credit' THEN amount ELSE 0 END) AS credits,
                      SUM(CASE WHEN direction = 'debit' THEN amount ELSE 0 END) AS debits
               FROM txns WHERE account_id = ?""",
            [account_id],
        )[0]
        profile = {
            "transactions": int(prof["n"]),
            "first": _iso_date(prof["first_ts"]) if prof["first_ts"] else None,
            "last": _iso_date(prof["last_ts"]) if prof["last_ts"] else None,
            "credits": float(prof["credits"] or 0),
            "debits": float(prof["debits"] or 0),
        }
        faces = self.face_screener.screen_account(account_id) if self.face_screener else []
        wl = self.watchlist_screener.screen_account(account_id) if self.watchlist_screener else []
        return CaseFile(account_id, findings, self.transactions(ids), profile, faces, wl)
