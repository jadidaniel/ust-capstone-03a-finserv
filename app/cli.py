"""Command-line entry points used by the subagents. Every command prints ONE JSON
document to stdout and nothing else; errors go to stderr with exit code 1.

    python -m app.cli analyze --account ACC-9042 --days 30
    python -m app.cli screen  [--account ACC-2205] [--cutoff 0.88]
    python -m app.cli draft   --account ACC-9042 [--mode template|llm] [--user analyst1]

Data is read-only. Free-text fields are masked on load, so output never contains
raw card numbers or other identifiers. ``draft --mode template`` writes nothing;
``draft --mode llm`` saves a DRAFT case that still needs Compliance Officer approval.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TX = ROOT / "data" / "aml_transactions.csv"
SAN = ROOT / "data" / "sanctions_list.csv"


def _finding(f: Any) -> dict[str, Any]:
    return {"finding_id": f.finding_id, "typology": f.typology, "account_id": f.account_id, "score": f.score,
            "band": f.band, "txn_ids": list(f.txn_ids), "summary": f.summary, "metrics": dict(f.metrics)}


def cmd_analyze(args: argparse.Namespace) -> dict[str, Any]:
    from app.analytics import AMLAnalyzer

    az = AMLAnalyzer(TX, SAN, window_days=args.days, round_trip_days=args.days)
    try:
        if args.account not in az.accounts():
            raise ValueError(f"unknown account {args.account}")
        fs = [f for f in az.all_findings() if f.account_id == args.account and f.typology != "SANCTIONS"]
        return {"account_id": args.account, "window_days": args.days,
                "structuring_flagged": any(f.typology == "STRUCTURING" for f in fs),
                "findings": [_finding(f) for f in fs]}
    finally:
        az.close()


def cmd_screen(args: argparse.Namespace) -> dict[str, Any]:
    from app.analytics import AMLAnalyzer

    az = AMLAnalyzer(TX, SAN, sanctions_cutoff=args.cutoff)
    try:
        fs = [f for f in az.sanctions_screen() if not args.account or f.account_id == args.account]
        return {"cutoff": args.cutoff, "matches": [
            {**_finding(f), "similarity": f.metrics.get("similarity"), "entity_id": f.metrics.get("entity_id"),
             "match": f.metrics.get("match")} for f in fs]}
    finally:
        az.close()


def cmd_draft(args: argparse.Namespace) -> dict[str, Any]:
    if args.mode == "llm":
        from app.service import InvestigationService

        svc = InvestigationService()
        out = svc.draft(args.user, args.account, "llm")
        return {"status": "DRAFT_PENDING_HITL" if out.ok else "NOT_DRAFTED", "message": out.message,
                "case_id": out.case_id, "account_id": args.account, "provider": out.provider,
                "blocked_by": out.blocked_by, "narrative": out.narrative, "validation_issues": out.issues,
                "requires_compliance_officer_approval": True}

    from app.agents.narrative import TXN_ID_RE, template_narrative, validate_narrative
    from app.analytics import AMLAnalyzer

    az = AMLAnalyzer(TX, SAN)
    try:
        case = az.build_case(args.account)
        text = template_narrative(case)
        issues = validate_narrative(text, case.txn_ids)
        return {"status": "DRAFT_PENDING_HITL", "account_id": args.account,
                "typologies": sorted({f.typology for f in case.findings}),
                "findings": [_finding(f) for f in case.findings],
                "cited_txn_ids": sorted(set(TXN_ID_RE.findall(text))),
                "narrative": text, "validation_issues": issues,
                "requires_compliance_officer_approval": True, "filed": False}
    finally:
        az.close()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze")
    a.add_argument("--account", required=True)
    a.add_argument("--days", type=int, default=7)
    s = sub.add_parser("screen")
    s.add_argument("--account")
    s.add_argument("--cutoff", type=float, default=0.88)
    d = sub.add_parser("draft")
    d.add_argument("--account", required=True)
    d.add_argument("--mode", choices=["template", "llm"], default="template")
    d.add_argument("--user", default="analyst1")
    args = p.parse_args(argv)
    try:
        result = {"analyze": cmd_analyze, "screen": cmd_screen, "draft": cmd_draft}[args.cmd](args)
    except Exception as exc:  # noqa: BLE001
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
