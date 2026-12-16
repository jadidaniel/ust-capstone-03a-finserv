"""AML/KYC Investigation Assistant (Streamlit).

Run from the project root:  streamlit run ui/streamlit_app.py

Nothing in this app files a report with a regulator. A Compliance Officer must
approve every SAR draft, and the approved text is exported for manual filing.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import streamlit as st

try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env")
except ImportError:  # python-dotenv is optional at runtime
    pass

from app.hitl import HITLError
from app.service import DEMO_USERS, InvestigationService

st.set_page_config(page_title="AML/KYC Investigation Assistant", layout="wide")


@st.cache_resource
def get_service() -> InvestigationService:
    return InvestigationService()


svc = get_service()


def render_faces(user: str, account: str) -> None:
    """Possible face matches, shown for a person to verify. Never an identification."""
    import base64

    reviews = svc.face_review(user, account)
    if svc.face_error:
        st.warning("Face screening is off: " + svc.face_error)
    for item in reviews:
        m = item["match"]
        st.warning(
            f"Possible face match (similarity {m['similarity']:.2f}). Onboarding photo {m['probe_id']} vs watchlist entry "
            f"{m['entry_id']}: {item['entry_label']}. This needs human verification and is not an identification."
        )
        c1, c2 = st.columns(2)
        for col, key, cap in ((c1, "probe_svg", "Onboarding photo"), (c2, "entry_svg", "Watchlist entry")):
            if item[key]:
                raw = item[key]
                mime = ("image/png" if raw[:4] == b"\x89PNG" else "image/jpeg" if raw[:2] == b"\xff\xd8"
                        else "image/svg+xml")
                uri = base64.b64encode(raw).decode()
                col.markdown(f'<img src="data:{mime};base64,{uri}" width="160" alt="{cap}">', unsafe_allow_html=True)
                col.caption(cap)

def render_watchlist(user: str, account: str) -> None:
    """Possible watchlist matches, shown for a person to verify. Never an identification."""
    if svc.watchlist_error:
        st.warning("Watchlist screening is off: " + svc.watchlist_error)
    for item in svc.watchlist_review(user, account):
        h = item["hit"]
        st.error(
            f"Possible watchlist match ({h['confidence']} confidence) on {', '.join(h['matched_on'])}. "
            f"Entry {item['entry_label']}. Name score {h['name_score']:.2f}, address score {h['address_score']:.2f}. "
            "This needs human verification and is not an identification."
        )


# ------------------------------------------------------------------ sidebar
st.sidebar.title("AML/KYC Assistant")
user_id = st.sidebar.selectbox(
    "Signed in as (demo login)", list(DEMO_USERS), format_func=lambda u: f"{DEMO_USERS[u]['name']} ({u})"
)
roles = DEMO_USERS[user_id]["roles"]
is_officer = "compliance_officer" in roles
st.sidebar.write(f"Role: **{', '.join(roles)}**")
st.sidebar.caption("Demo identity only. Replace with SSO before real use.")
if svc.ephemeral_secret:
    st.sidebar.warning("OBO_SIGNING_SECRET is not set. Using a temporary secret for this run.")
st.sidebar.info(
    "Drafts only. A Compliance Officer must approve every SAR draft. "
    "This app never files anything with a regulator."
)

st.title("AML/KYC Investigation Assistant")
tab_over, tab_alerts, tab_draft, tab_review, tab_audit = st.tabs(
    ["Overview", "Alerts", "SAR draft", "Compliance review", "Audit"]
)

# ------------------------------------------------------------------ overview
with tab_over:
    ov = svc.overview()
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Transactions", ov["transactions"])
    c2.metric("Accounts", ov["accounts"])
    c3.metric("Sensitive values masked on load", ov["masked_values"])
    c4.metric("Sanctions/PEP entries", ov["sanctions_entries"])
    st.subheader("Account risk")
    st.dataframe(svc.account_risk(), use_container_width=True, hide_index=True)
    st.caption("Card numbers and other identifiers in free text are masked before analysis, display, or any model call.")

# ------------------------------------------------------------------ alerts
with tab_alerts:
    findings = svc.findings()
    rows = [
        {"finding": f.finding_id, "typology": f.typology, "account": f.account_id, "score": f.score,
         "band": f.band, "txn_ids": ", ".join(f.txn_ids), "summary": f.summary}
        for f in findings
    ]
    kind = st.multiselect("Filter by typology", sorted({r["typology"] for r in rows}))
    shown = [r for r in rows if not kind or r["typology"] in kind]
    st.dataframe(shown, use_container_width=True, hide_index=True)
    st.caption("Alerts are screening results for review, not conclusions about any person.")

# ------------------------------------------------------------------ SAR draft
with tab_draft:
    accounts = [r["account_id"] for r in svc.account_risk() if r["alerts"] > 0]
    if not accounts:
        st.info("No alerts to investigate.")
    else:
        account = st.selectbox("Account", accounts)
        case = svc.case_file(account)
        if not svc.can_view(user_id, account):
            st.warning("You are not assigned to this account. Drafting will be refused.")
        with st.expander("Evidence (masked)", expanded=False):
            st.dataframe(case.transactions, use_container_width=True, hide_index=True)
        render_faces(user_id, account)
        render_watchlist(user_id, account)

        mode_label = st.radio(
            "Drafting mode",
            ["Template (no LLM, fully grounded)", "LLM via guardrails (Claude, Ollama fallback)"],
            horizontal=True,
        )
        mode = "template" if mode_label.startswith("Template") else "llm"
        if st.button("Draft SAR narrative", type="primary"):
            with st.spinner("Drafting..."):
                st.session_state["outcome"] = svc.draft(user_id, account, mode)

        outcome = st.session_state.get("outcome")
        if outcome:
            (st.success if outcome.ok else st.error)(outcome.message)
            if outcome.provider:
                st.caption(f"Answered by: {outcome.provider}")
            if outcome.guard_results:
                with st.expander("Guardrail trace (24 controls)"):
                    st.dataframe(
                        [{"control": r.control_id, "layer": r.layer, "name": r.name,
                          "action": r.action.value, "detail": r.detail} for r in outcome.guard_results],
                        use_container_width=True, hide_index=True,
                    )

        st.divider()
        st.subheader("Cases for this account")
        existing = svc.cases.list_cases(account_id=account)
        if not existing:
            st.caption("No drafts yet.")
        else:
            labels = {c["case_id"]: f"{c['case_id']}  [{c['status']}]  by {c['author']}" for c in existing}
            default = outcome.case_id if outcome and outcome.case_id in labels else None
            options = list(labels)
            case_id = st.selectbox(
                "Case", options, format_func=lambda c: labels[c],
                index=options.index(default) if default else 0,
            )
            row = svc.cases.get(case_id)
            editable = row["status"] in ("DRAFT", "REJECTED")
            text = st.text_area("Narrative", row["narrative"], height=420, disabled=not editable,
                                key=f"text-{case_id}-{row['updated_at']}")
            issues = svc.validate(text, account)
            if issues:
                st.error("Validation issues (submission is blocked until fixed):")
                for i in issues:
                    st.write(f"- {i}")
            else:
                st.success("Validation passed: sections present, every figure cited to a known txn_id.")
            if row["status"] == "REJECTED":
                st.warning(f"Rejected by {row['approver']}: {row['decision_note']}")

            b1, b2 = st.columns(2)
            try:
                if b1.button("Save edits", disabled=not editable or text == row["narrative"]):
                    svc.edit(user_id, case_id, text)
                    st.rerun()
                if b2.button("Submit for Compliance Officer review", disabled=row["status"] != "DRAFT" or bool(issues)):
                    svc.submit(user_id, case_id)
                    st.rerun()
            except HITLError as exc:
                st.error(str(exc))

# ------------------------------------------------------------------ review
with tab_review:
    if not is_officer:
        st.info("Only a Compliance Officer can review and approve. Switch user in the sidebar.")
    else:
        pending = svc.cases.list_cases(status="PENDING_REVIEW")
        if not pending:
            st.caption("No cases waiting for review.")
        for c in pending:
            with st.expander(f"{c['case_id']} | {c['account_id']} | drafted by {c['author']}", expanded=True):
                render_faces(user_id, c["account_id"])
                render_watchlist(user_id, c["account_id"])
                st.text(c["narrative"])
                problems = svc.validate(c["narrative"], c["account_id"])
                if problems:
                    st.error("Validation issues: " + "; ".join(problems))
                note = st.text_input("Decision note (required)", key=f"note-{c['case_id']}")
                a, r = st.columns(2)
                try:
                    if a.button("Approve", key=f"ap-{c['case_id']}", type="primary"):
                        svc.approve(user_id, c["case_id"], note)
                        st.rerun()
                    if r.button("Reject", key=f"rj-{c['case_id']}"):
                        svc.reject(user_id, c["case_id"], note)
                        st.rerun()
                except HITLError as exc:
                    st.error(str(exc))

    st.divider()
    st.subheader("Approved drafts")
    for c in svc.cases.list_cases(status="APPROVED"):
        st.write(f"{c['case_id']} | {c['account_id']} | approved by {c['approver']}")
        try:
            export = svc.export(user_id, c["case_id"])
            st.download_button("Download approved draft (not filed)", export, file_name=f"{c['case_id']}.txt",
                               key=f"dl-{c['case_id']}")
        except HITLError as exc:
            st.error(str(exc))

# ------------------------------------------------------------------ audit
with tab_audit:
    ok = svc.audit_ok()
    (st.success if ok else st.error)("Audit chain verified." if ok else "AUDIT CHAIN BROKEN: possible tampering.")
    tail = svc.audit_tail()
    if tail:
        st.dataframe(
            [{k: v for k, v in json.loads(line).items() if k in ("seq", "ts", "event", "case_id", "user_id", "status",
                                                                   "blocked_by", "provider")} for line in tail],
            use_container_width=True, hide_index=True,
        )
    else:
        st.caption("No audit entries yet.")
