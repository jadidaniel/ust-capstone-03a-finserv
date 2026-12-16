"""DuckDB analysis of the transaction data: typology detection and sanctions screening.

Detections (defaults in ``Thresholds``):
    structuring      >= 3 cash deposits just under the reporting threshold within a window
    smurfing         structuring spread across >= 2 branches
    rapid_movement   a large outbound wire/transfer that passes through most of the
                     credits received shortly before it (velocity of funds)
    velocity_spike   credit volume in one window far above the account's own baseline
    cross_border     outbound wire to a jurisdiction outside the domestic set
    sanctions / pep  counterparty or holder matches the screening list

The ``card_number`` column is never selected: card data cannot reach a finding,
the UI or an LLM prompt. Memo text is masked on the way out.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import duckdb

from app.masking import mask_account_number, mask_text

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[2] / "data"

SEVERITY_ORDER = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


@dataclass(frozen=True)
class Thresholds:
    reporting_threshold: float = 10_000.0
    structuring_floor: float = 8_000.0  # deposits in [floor, threshold) count
    structuring_min_count: int = 3
    window_days: int = 7
    rapid_min_amount: float = 10_000.0
    rapid_min_ratio: float = 0.7  # outflow / recent inflow
    rapid_max_ratio: float = 1.1
    velocity_min_ratio: float = 3.0  # window credits / baseline credits for same length
    velocity_min_amount: float = 10_000.0
    domestic_countries: frozenset[str] = frozenset({"US"})
    fuzzy_match_ratio: float = 0.85


@dataclass
class Finding:
    typology: str
    severity: str
    account_id: str
    summary: str
    transaction_ids: list[str]
    metrics: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScreeningMatch:
    account_id: str
    screened_name: str
    role: str  # counterparty | account_holder
    entity_id: str
    entity_name: str
    list_type: str  # SANCTIONS | PEP
    program: str
    match_type: str  # exact | alias | fuzzy
    score: float
    transaction_ids: list[str]


@dataclass
class AccountAnalysis:
    account_id: str
    account_holder: str
    transaction_count: int
    first_ts: str
    last_ts: str
    findings: list[Finding]
    screening: list[ScreeningMatch]
    risk: str

    @property
    def flagged_transaction_ids(self) -> list[str]:
        ids: set[str] = set()
        for f in self.findings:
            ids.update(f.transaction_ids)
        for m in self.screening:
            ids.update(m.transaction_ids)
        return sorted(ids)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["flagged_transaction_ids"] = self.flagged_transaction_ids
        return data


def _sql_path(path: Path) -> str:
    return path.as_posix().replace("'", "''")


def connect(data_dir: Path | str | None = None) -> duckdb.DuckDBPyConnection:
    """In-memory DuckDB with typed ``txns`` and ``screening_list`` views."""
    base = Path(data_dir) if data_dir else DEFAULT_DATA_DIR
    txns = base / "aml_transactions.csv"
    screening = base / "sanctions_list.csv"
    con = duckdb.connect()
    # all_varchar so nothing is guessed as a number; card_number is never selected.
    con.execute(
        f"""
        CREATE VIEW txns AS
        SELECT
            transaction_id,
            CAST("timestamp" AS TIMESTAMP)   AS ts,
            account_id,
            coalesce(account_holder, '')     AS account_holder,
            txn_type,
            coalesce(channel, '')            AS channel,
            direction,
            CAST(amount AS DOUBLE)           AS amount,
            coalesce(currency, '')           AS currency,
            coalesce(counterparty, '')       AS counterparty,
            coalesce(counterparty_account, '') AS counterparty_account,
            coalesce(branch, '')             AS branch,
            coalesce(country, '')            AS country,
            coalesce(memo, '')               AS memo
        FROM read_csv('{_sql_path(txns)}', header = true, all_varchar = true)
        """
    )
    con.execute(
        f"""
        CREATE VIEW screening_list AS
        SELECT entity_id, name, entity_type, list_type, coalesce(program, '') AS program,
               coalesce(aliases, '') AS aliases
        FROM read_csv('{_sql_path(screening)}', header = true, all_varchar = true)
        """
    )
    return con


def _fmt_money(amount: float) -> str:
    return f"${amount:,.2f}"


def _fmt_ts(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:%M")


class AMLAnalyzer:
    def __init__(
        self,
        data_dir: Path | str | None = None,
        thresholds: Thresholds | None = None,
    ) -> None:
        self.con = connect(data_dir)
        self.t = thresholds or Thresholds()

    # ------------------------------------------------------------ data access

    def accounts(self) -> list[str]:
        rows = self.con.execute("SELECT DISTINCT account_id FROM txns ORDER BY 1").fetchall()
        return [r[0] for r in rows]

    def transactions(self, account_id: str) -> list[dict[str, Any]]:
        """Masked transactions for display or LLM evidence (no card data)."""
        cur = self.con.execute(
            """
            SELECT transaction_id, ts, account_id, txn_type, channel, direction, amount,
                   currency, counterparty, counterparty_account, branch, country, memo
            FROM txns WHERE account_id = ? ORDER BY ts, transaction_id
            """,
            [account_id],
        )
        cols = [d[0] for d in cur.description]
        out = []
        for row in cur.fetchall():
            rec = dict(zip(cols, row))
            rec["timestamp"] = _fmt_ts(rec.pop("ts"))
            rec["counterparty_account"] = mask_account_number(rec["counterparty_account"])
            rec["memo"] = mask_text(rec["memo"])
            out.append(rec)
        return out

    # ------------------------------------------------------------ detections

    def detect_structuring(self, account_id: str) -> list[Finding]:
        t = self.t
        days = int(t.window_days)
        rows = self.con.execute(
            f"""
            WITH dep AS (
                SELECT * FROM txns
                WHERE account_id = ? AND txn_type = 'CASH_DEPOSIT' AND direction = 'CREDIT'
                  AND amount >= ? AND amount < ?
            )
            SELECT list(b.transaction_id ORDER BY b.ts) AS ids,
                   count(*)                             AS n,
                   count(DISTINCT b.branch)             AS branches,
                   count(DISTINCT CAST(b.ts AS DATE))   AS days,
                   sum(b.amount)                        AS total,
                   min(b.ts)                            AS first_ts,
                   max(b.ts)                            AS last_ts,
                   list(DISTINCT b.branch)              AS branch_list,
                   list(DISTINCT b.amount)              AS amounts
            FROM dep a
            JOIN dep b ON b.ts BETWEEN a.ts AND a.ts + INTERVAL {days} DAY
            GROUP BY a.transaction_id
            HAVING count(*) >= ?
            ORDER BY n DESC, total DESC
            LIMIT 1
            """,
            [account_id, t.structuring_floor, t.reporting_threshold, t.structuring_min_count],
        ).fetchall()
        if not rows:
            return []
        ids, n, branches, ndays, total, first_ts, last_ts, branch_list, amounts = rows[0]
        amount_text = (
            f"{_fmt_money(amounts[0])} each" if len(amounts) == 1 else "amounts between "
            f"{_fmt_money(min(amounts))} and {_fmt_money(max(amounts))}"
        )
        findings = [
            Finding(
                typology="structuring",
                severity="HIGH",
                account_id=account_id,
                summary=(
                    f"{n} cash deposits of {amount_text}, all below the "
                    f"{_fmt_money(t.reporting_threshold)} reporting threshold, totalling "
                    f"{_fmt_money(total)} on {ndays} separate days between "
                    f"{_fmt_ts(first_ts)} and {_fmt_ts(last_ts)}."
                ),
                transaction_ids=list(ids),
                metrics={
                    "count": n,
                    "total": round(total, 2),
                    "distinct_days": ndays,
                    "first_ts": _fmt_ts(first_ts),
                    "last_ts": _fmt_ts(last_ts),
                },
            )
        ]
        if branches >= 2:
            findings.append(
                Finding(
                    typology="smurfing",
                    severity="HIGH",
                    account_id=account_id,
                    summary=(
                        f"The {n} sub-threshold cash deposits were made at {branches} "
                        f"different branches ({', '.join(sorted(branch_list))})."
                    ),
                    transaction_ids=list(ids),
                    metrics={"distinct_branches": branches, "branches": sorted(branch_list)},
                )
            )
        return findings

    def detect_rapid_movement(self, account_id: str) -> list[Finding]:
        t = self.t
        days = int(t.window_days)
        rows = self.con.execute(
            f"""
            SELECT o.transaction_id, o.amount, o.ts, o.country, o.counterparty,
                   list(i.transaction_id ORDER BY i.ts) AS in_ids,
                   sum(i.amount)                        AS in_total
            FROM txns o
            JOIN txns i
              ON i.account_id = o.account_id AND i.direction = 'CREDIT'
             AND i.ts BETWEEN o.ts - INTERVAL {days} DAY AND o.ts
            WHERE o.account_id = ? AND o.direction = 'DEBIT'
              AND o.txn_type IN ('WIRE_OUT', 'TRANSFER_OUT') AND o.amount >= ?
            GROUP BY ALL
            HAVING o.amount BETWEEN ? * sum(i.amount) AND ? * sum(i.amount)
            ORDER BY o.ts
            """,
            [account_id, t.rapid_min_amount, t.rapid_min_ratio, t.rapid_max_ratio],
        ).fetchall()
        findings = []
        for out_id, amount, ts, country, counterparty, in_ids, in_total in rows:
            ratio = amount / in_total
            findings.append(
                Finding(
                    typology="rapid_movement",
                    severity="HIGH",
                    account_id=account_id,
                    summary=(
                        f"Outbound transfer of {_fmt_money(amount)} on {_fmt_ts(ts)} to "
                        f"{counterparty or 'an unnamed counterparty'} ({country or 'country not known'}) "
                        f"moved {ratio:.0%} of the {_fmt_money(in_total)} credited in the "
                        f"preceding {days} days."
                    ),
                    transaction_ids=[out_id, *in_ids],
                    metrics={
                        "outflow": round(amount, 2),
                        "inflow": round(in_total, 2),
                        "ratio": round(ratio, 3),
                    },
                )
            )
        return findings

    def detect_velocity_spike(self, account_id: str) -> list[Finding]:
        t = self.t
        days = int(t.window_days)
        span = self.con.execute(
            "SELECT min(ts), max(ts), sum(amount) FILTER (WHERE direction = 'CREDIT') "
            "FROM txns WHERE account_id = ?",
            [account_id],
        ).fetchone()
        first_ts, last_ts, all_credits = span
        if first_ts is None or not all_credits:
            return []
        span_days = max((last_ts - first_ts).total_seconds() / 86_400, days)
        rows = self.con.execute(
            f"""
            WITH cr AS (SELECT * FROM txns WHERE account_id = ? AND direction = 'CREDIT')
            SELECT list(b.transaction_id ORDER BY b.ts), sum(b.amount), min(b.ts), max(b.ts)
            FROM cr a JOIN cr b ON b.ts BETWEEN a.ts AND a.ts + INTERVAL {days} DAY
            GROUP BY a.transaction_id
            ORDER BY sum(b.amount) DESC
            LIMIT 1
            """,
            [account_id],
        ).fetchall()
        if not rows:
            return []
        ids, window_total, w_first, w_last = rows[0]
        outside_days = span_days - days
        outside_total = all_credits - window_total
        if outside_days <= 0:
            return []
        baseline = outside_total / outside_days * days
        ratio = window_total / baseline if baseline > 0 else float("inf")
        if window_total < t.velocity_min_amount or ratio < t.velocity_min_ratio:
            return []
        ratio_text = "with no other credits outside it" if baseline == 0 else f"{ratio:.1f}x the account's baseline"
        return [
            Finding(
                typology="velocity_spike",
                severity="MEDIUM",
                account_id=account_id,
                summary=(
                    f"Credits of {_fmt_money(window_total)} between {_fmt_ts(w_first)} and "
                    f"{_fmt_ts(w_last)}, {ratio_text} for a {days}-day period "
                    f"(baseline {_fmt_money(baseline)})."
                ),
                transaction_ids=list(ids),
                metrics={
                    "window_total": round(window_total, 2),
                    "baseline": round(baseline, 2),
                    "ratio": None if baseline == 0 else round(ratio, 2),
                },
            )
        ]

    def detect_cross_border(self, account_id: str) -> list[Finding]:
        rows = self.con.execute(
            """
            SELECT transaction_id, amount, ts, country, counterparty FROM txns
            WHERE account_id = ? AND txn_type = 'WIRE_OUT' AND country <> ''
            ORDER BY ts
            """,
            [account_id],
        ).fetchall()
        findings = []
        for txn_id, amount, ts, country, counterparty in rows:
            if country in self.t.domestic_countries:
                continue
            findings.append(
                Finding(
                    typology="cross_border_wire",
                    severity="MEDIUM",
                    account_id=account_id,
                    summary=(
                        f"Outbound wire of {_fmt_money(amount)} on {_fmt_ts(ts)} to "
                        f"{counterparty or 'an unnamed counterparty'} in jurisdiction {country}."
                    ),
                    transaction_ids=[txn_id],
                    metrics={"amount": round(amount, 2), "country": country},
                )
            )
        return findings

    # ------------------------------------------------------------ screening

    _SUFFIXES = re.compile(
        r"\b(?:llc|ltd|limited|inc|incorporated|co|corp|corporation|company|plc|gmbh|sa)\b"
    )
    _TITLES = re.compile(r"\b(?:minister|governor|ambassador|senator|mr|mrs|ms|dr)\b")

    @classmethod
    def normalise_name(cls, name: str) -> str:
        text = re.sub(r"[^a-z0-9 ]+", " ", (name or "").lower())
        text = cls._TITLES.sub(" ", cls._SUFFIXES.sub(" ", text))
        return " ".join(text.split())

    def screen(self, account_id: str) -> list[ScreeningMatch]:
        entries = self.con.execute(
            "SELECT entity_id, name, list_type, program, aliases FROM screening_list"
        ).fetchall()
        names: list[tuple[str, str, list[str]]] = []  # (role, name, txn ids)
        holder_rows = self.con.execute(
            "SELECT DISTINCT account_holder FROM txns WHERE account_id = ? AND account_holder <> ''",
            [account_id],
        ).fetchall()
        for (holder,) in holder_rows:
            names.append(("account_holder", holder, []))
        cp_rows = self.con.execute(
            """
            SELECT counterparty, list(transaction_id ORDER BY ts) FROM txns
            WHERE account_id = ? AND counterparty <> '' GROUP BY counterparty
            """,
            [account_id],
        ).fetchall()
        for cp, ids in cp_rows:
            names.append(("counterparty", cp, list(ids)))

        matches = []
        for role, raw, ids in names:
            screened = self.normalise_name(raw)
            if not screened:
                continue
            best: tuple[float, str, tuple] | None = None
            for entry in entries:
                entity_id, name, list_type, program, aliases = entry
                candidates = [("exact", name)] + [
                    ("alias", a) for a in aliases.split("|") if a.strip()
                ]
                for kind, candidate in candidates:
                    cand = self.normalise_name(candidate)
                    if not cand:
                        continue
                    if cand == screened:
                        score, match_type = 1.0, kind
                    else:
                        score = difflib.SequenceMatcher(None, screened, cand).ratio()
                        match_type = "fuzzy"
                        if score < self.t.fuzzy_match_ratio:
                            continue
                    if best is None or score > best[0]:
                        best = (score, match_type, entry)
            if best:
                score, match_type, (entity_id, name, list_type, program, _) = best
                matches.append(
                    ScreeningMatch(
                        account_id=account_id,
                        screened_name=raw,
                        role=role,
                        entity_id=entity_id,
                        entity_name=name,
                        list_type=list_type,
                        program=program,
                        match_type=match_type,
                        score=round(score, 3),
                        transaction_ids=ids,
                    )
                )
        return matches

    # ------------------------------------------------------------ summary

    def analyse(self, account_id: str) -> AccountAnalysis:
        info = self.con.execute(
            "SELECT any_value(account_holder), count(*), min(ts), max(ts) FROM txns "
            "WHERE account_id = ?",
            [account_id],
        ).fetchone()
        if not info or not info[1]:
            raise KeyError(f"unknown account {account_id}")
        holder, count, first_ts, last_ts = info
        findings = (
            self.detect_structuring(account_id)
            + self.detect_rapid_movement(account_id)
            + self.detect_velocity_spike(account_id)
            + self.detect_cross_border(account_id)
        )
        screening = self.screen(account_id)
        return AccountAnalysis(
            account_id=account_id,
            account_holder=holder,
            transaction_count=count,
            first_ts=_fmt_ts(first_ts),
            last_ts=_fmt_ts(last_ts),
            findings=findings,
            screening=screening,
            risk=self.risk(findings, screening),
        )

    @staticmethod
    def risk(findings: list[Finding], screening: list[ScreeningMatch]) -> str:
        typologies = {f.typology for f in findings}
        confirmed_hit = any(m.match_type in ("exact", "alias") for m in screening)
        if confirmed_hit:
            return "HIGH"
        if "structuring" in typologies and typologies & {"rapid_movement", "velocity_spike"}:
            return "HIGH"
        if findings or screening:
            return "MEDIUM"
        return "LOW"

    def portfolio(self) -> list[AccountAnalysis]:
        results = [self.analyse(a) for a in self.accounts()]
        return sorted(results, key=lambda a: (-SEVERITY_ORDER[a.risk], a.account_id))
