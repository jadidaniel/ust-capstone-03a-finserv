"""Streamlit UI for the AML/KYC Investigation Assistant.

Run from the project root:  streamlit run ui/streamlit_app.py

Demo mode: the sidebar switches between synthetic demo users (an investigator
and two compliance officers). All data is synthetic, card data is never loaded,
and SAR drafts go through the guardrail middleware and the LLM router.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from app.guardrails.middleware import GuardrailViolation  # noqa: E402
from app.hitl import APPROVED, NEEDS_REVISION, PENDING, REJECTED, ApprovalError  # noqa: E402
from app.service import ROLE_LABELS, InvestigationService  # noqa: E402

RISK_ICON = {"HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟢"}
STATUS_ICON = {PENDING: "⏳", NEEDS_REVISION: "✏️", APPROVED: "✅", REJECTED: "⛔"}

st.set_page_config(page_title="AML/KYC Investigation Assistant", page_icon="🛡️", layout="wide")


@st.cache_resource
def get_service() -> InvestigationService:
    return InvestigationService()


def show_error(exc: Exception) -> None:
    if isinstance(exc, GuardrailViolation):
        st.error(f"Blocked by guardrail {exc.result.control_id} ({exc.result.name}).")
    else:
        st.error(str(exc))


service = get_service()

# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.header("🛡️ FinServ AML/KYC")
    user_id = st.selectbox(
        "Signed in as (demo)",
        list(service.users),
        format_func=lambda uid: service.users[uid].label,
    )
    user = service.user(user_id)
    principal = user.principal
    st.caption(f"Role: **{ROLE_LABELS.get(user.role, user.role)}**")
    st.divider()
    st.caption(
        "Synthetic data only. Card numbers are never loaded; memos and counterparty "
        "accounts are masked. SAR drafts need Compliance Officer approval."
    )

st.title("AML/KYC Investigation Assistant")
tab_portfolio, tab_investigate, tab_sars, tab_identity, tab_photo = st.tabs(
    ["📊 Portfolio", "🔎 Investigate", "📝 SAR approvals", "🪪 Identity check", "📷 Photo check"]
)

# ---------------------------------------------------------------- portfolio
with tab_portfolio:
    try:
        portfolio = service.portfolio(principal)
    except Exception as exc:  # noqa: BLE001
        show_error(exc)
        portfolio = []
    if portfolio:
        counts = pd.Series([a.risk for a in portfolio]).value_counts()
        c1, c2, c3 = st.columns(3)
        c1.metric("High risk", int(counts.get("HIGH", 0)))
        c2.metric("Medium risk", int(counts.get("MEDIUM", 0)))
        c3.metric("Low risk", int(counts.get("LOW", 0)))
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Risk": f"{RISK_ICON[a.risk]} {a.risk}",
                        "Account": a.account_id,
                        "Typologies": ", ".join(sorted({f.typology for f in a.findings})) or "—",
                        "Screening hits": ", ".join(m.entity_id for m in a.screening) or "—",
                        "Transactions": a.transaction_count,
                        "Period": f"{a.first_ts[:10]} → {a.last_ts[:10]}",
                    }
                    for a in portfolio
                ]
            ),
            hide_index=True,
            use_container_width=True,
        )

# ---------------------------------------------------------------- investigate
with tab_investigate:
    accounts = [a.account_id for a in portfolio]
    if not accounts:
        st.info("No accounts assigned to you.")
    else:
        account_id = st.selectbox(
            "Account",
            accounts,
            format_func=lambda a: f"{RISK_ICON[next(p.risk for p in portfolio if p.account_id == a)]} {a}",
        )
        analysis = service.analyse(principal, account_id)
        st.subheader(f"{account_id} · risk {RISK_ICON[analysis.risk]} {analysis.risk}")
        st.caption(
            f"{analysis.transaction_count} transactions, {analysis.first_ts} → {analysis.last_ts}"
        )

        left, right = st.columns([3, 2])
        with left:
            st.markdown("**Typology findings**")
            if not analysis.findings:
                st.success("No structuring, velocity or cross-border anomalies detected.")
            for f in analysis.findings:
                with st.expander(f"{RISK_ICON.get(f.severity, '')} {f.typology} ({f.severity})", expanded=True):
                    st.write(f.summary)
                    st.caption("Transactions: " + ", ".join(f.transaction_ids))
        with right:
            st.markdown("**Sanctions / PEP screening**")
            if not analysis.screening:
                st.success("No screening-list matches.")
            for m in analysis.screening:
                st.error(
                    f"**{m.list_type}** match {m.entity_id}: {m.role.replace('_', ' ')} "
                    f"*{m.screened_name}* ({m.match_type}, score {m.score:.2f})"
                    + (f" — {', '.join(m.transaction_ids)}" if m.transaction_ids else "")
                )

        st.markdown("**Transactions (masked)**")
        flagged = set(analysis.flagged_transaction_ids)
        txns = pd.DataFrame(service.transactions(principal, account_id))
        txns.insert(0, "flag", txns["transaction_id"].map(lambda t: "⚠️" if t in flagged else ""))
        st.dataframe(txns, hide_index=True, use_container_width=True)

        st.divider()
        st.markdown("**Draft a SAR narrative**")
        if user.role != "investigator":
            st.info("Only investigators draft SARs. Compliance Officers review them in the SAR approvals tab.")
        elif not flagged:
            st.info("Nothing suspicious was found for this account, so there is nothing to report.")
        else:
            mode = st.radio(
                "Drafting mode",
                ["llm", "template"],
                format_func=lambda m: "LLM (Claude, Ollama fallback)" if m == "llm" else "Deterministic template",
                horizontal=True,
            )
            if st.button("Draft SAR", type="primary"):
                with st.spinner("Drafting through the guardrails…"):
                    try:
                        case = service.draft_sar(principal, account_id, mode)
                        st.session_state["last_sar"] = case.sar_id
                        if case.status == PENDING:
                            st.success(f"{case.sar_id} drafted and sent for Compliance Officer approval.")
                        else:
                            st.warning(f"{case.sar_id} failed the citation checks; it needs revision.")
                    except Exception as exc:  # noqa: BLE001
                        show_error(exc)

# ---------------------------------------------------------------- SARs
with tab_sars:
    status_filter = st.selectbox(
        "Status", ["All", PENDING, NEEDS_REVISION, APPROVED, REJECTED], index=0
    )
    cases = service.list_sars(principal, None if status_filter == "All" else status_filter)
    if not cases:
        st.info("No SARs yet. Draft one from the Investigate tab.")
    for case in cases:
        title = (
            f"{STATUS_ICON.get(case.status, '')} {case.sar_id} · {case.account_id} · "
            f"{case.status} · drafted by {case.drafted_by} ({case.provider})"
        )
        with st.expander(title, expanded=case.sar_id == st.session_state.get("last_sar")):
            check = case.citation_check
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Risk", case.risk or "—")
            m2.metric("Citation check", "pass" if check.get("passed") else "fail")
            m3.metric("Groundedness", f"{case.groundedness:.2f}" if case.groundedness is not None else "—")
            m4.metric("Cited transactions", len(check.get("cited_ids", [])))
            if case.fallback_reason:
                st.caption(f"Template used: {case.fallback_reason}.")
            for issue in check.get("issues", []):
                st.warning(issue)
            st.text_area(
                "Narrative", case.narrative, height=360, disabled=True, key=f"n-{case.sar_id}"
            )
            st.caption("Flagged transactions: " + ", ".join(case.flagged_ids))

            if case.status in (APPROVED, REJECTED):
                st.write(f"**{case.status}** by {case.decided_by} at {case.decided_at}: {case.decision_comment}")
            elif case.status == PENDING and user.role == "compliance_officer":
                if case.drafted_by == user.user_id:
                    st.info("You drafted this SAR, so another Compliance Officer must decide it.")
                else:
                    comment = st.text_area(
                        "Decision comment (required)", key=f"c-{case.sar_id}",
                        placeholder="Reviewed evidence and citations; reason for decision…",
                    )
                    a, r = st.columns(2)
                    for col, label, fn in (
                        (a, "Approve for filing", service.approve_sar),
                        (r, "Reject", service.reject_sar),
                    ):
                        if col.button(label, key=f"{label}-{case.sar_id}"):
                            try:
                                fn(principal, case.sar_id, comment)
                                st.rerun()
                            except (ApprovalError, PermissionError) as exc:
                                show_error(exc)
            elif case.status == PENDING:
                st.info("Waiting for a Compliance Officer decision.")

            with st.popover("Audit trail"):
                st.dataframe(pd.DataFrame(service.sar_events(principal, case.sar_id)), hide_index=True)

# ---------------------------------------------------------------- identity check
VERDICT_ICON = {"FRAUD": "🔴", "GENUINE": "🟢"}
SEVERITY_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "OK": "🟢"}
FEATURE_HELP = {
    "gid_valid": "ID format and check digit are valid",
    "gid_issued": "ID exists in the registry",
    "gid_name_sim": "Name similarity to the ID's registry record",
    "gid_addr_sim": "Address similarity to the ID's registry record",
    "bm25_top": "Best BM25 score against the registry (normalised)",
    "best_name_sim": "Best name similarity across the registry",
    "best_addr_sim": "Best address similarity across the registry",
    "dup_identity": "Same name and address under a different ID",
    "name_shape_ok": "Name has given and family name, letters only",
    "name_placeholder": "Name is a placeholder",
    "addr_shape_ok": "Address has house number and street",
    "addr_placeholder": "Address is a PO box or placeholder",
    "name_tokens": "Number of name tokens (capped)",
}

with tab_identity:
    st.markdown(
        "Matches **name, address and government ID** against the KYC registry using **BM25** "
        "and **character n-gram similarity**, then a **logistic-regression classifier** predicts "
        "whether the customer is **FRAUD** or **GENUINE**. The check uses only these three fields. "
        "No LLM is called and the submission is not stored."
    )
    with st.form("identity_form", clear_on_submit=False):
        f_name = st.text_input("Full name", placeholder="e.g. Amara Lindqvist-Osei", max_chars=100)
        f_address = st.text_input(
            "Address", placeholder="e.g. 14 Harrow Gate, Brackenview, R3K 2T9, CA", max_chars=200
        )
        f_gid = st.text_input(
            "Government ID (reference)",
            placeholder="GID-12345678",
            max_chars=32,
            help="Synthetic reference format GID-12345678. Real government ID numbers are refused and never stored.",
        )
        submitted = st.form_submit_button("Check identity", type="primary")

    if submitted:
        if not (f_name.strip() and f_address.strip() and f_gid.strip()):
            st.error("Name, address and government ID are all required.")
        else:
            try:
                st.session_state["identity_result"] = service.verify_identity(
                    principal, f_name, f_address, f_gid
                )
            except Exception as exc:  # noqa: BLE001
                st.session_state.pop("identity_result", None)
                show_error(exc)

    result = st.session_state.get("identity_result")
    if result is not None:
        st.divider()
        if result.verdict == "FRAUD":
            st.error(f"{VERDICT_ICON[result.verdict]} **Predicted FRAUD** · fraud probability {result.fraud_probability:.0%}")
        else:
            st.success(f"{VERDICT_ICON[result.verdict]} **Predicted GENUINE** · fraud probability {result.fraud_probability:.0%}")
        st.caption(f"Checked: {result.name} · {result.address} · {result.govt_id}")

        left, right = st.columns([3, 2])
        with left:
            st.markdown("**Explanations**")
            st.dataframe(
                pd.DataFrame(
                    [
                        {"Severity": f"{SEVERITY_ICON[s.severity]} {s.severity}", "Check": s.code, "Finding": s.message}
                        for s in result.signals
                    ]
                ),
                hide_index=True,
                use_container_width=True,
            )
            st.markdown("**Top drivers of the prediction** (positive pushes toward FRAUD)")
            st.dataframe(
                pd.DataFrame(
                    [{"Feature": f, "Value": result.features[f], "Contribution": c, "Meaning": FEATURE_HELP[f]}
                     for f, c in result.drivers]
                ),
                hide_index=True,
                use_container_width=True,
            )
        with right:
            st.markdown("**Closest registry matches (BM25 + similarity)**")
            if not result.candidates:
                st.info("No similar records.")
            st.dataframe(
                pd.DataFrame(
                    [
                        {"Govt ID": c.govt_id, "Name": c.name, "Address": c.address,
                         "BM25": c.bm25, "Name sim": c.name_similarity, "Address sim": c.address_similarity}
                        for c in result.candidates
                    ]
                ),
                hide_index=True,
                use_container_width=True,
            )
            if result.matched_record:
                st.caption(f"Registry record for this ID: {result.matched_record['name']} · {result.matched_record['address']}")
        with st.expander("All features"):
            st.dataframe(
                pd.DataFrame([{"Feature": k, "Value": v, "Meaning": FEATURE_HELP[k]} for k, v in result.features.items()]),
                hide_index=True,
                use_container_width=True,
            )

    m = service.classifier.describe()
    st.caption(
        f"Classifier trained on {m['samples']} synthetic examples. Holdout accuracy "
        f"{m['holdout_accuracy']:.0%}, fraud precision {m['holdout_fraud_precision']:.0%}, "
        f"recall {m['holdout_fraud_recall']:.0%}. Synthetic data: these scores show the pipeline "
        "works, not performance on real customers."
    )

# ---------------------------------------------------------------- photo check
PHOTO_ICON = {"OK": "🟢", "MEDIUM": "🟡", "HIGH": "🟠", "CRITICAL": "🔴"}

with tab_photo:
    st.markdown(
        "Quality and reuse checks on a photo: readable JPEG or PNG, not blank, not too small, "
        "and not already checked in this session. **No face matching** is done, so this does "
        "not confirm who is in the photo."
    )
    f_photo = st.file_uploader("Photo (JPEG or PNG, max 5 MB)", type=["jpg", "jpeg", "png"], key="photo_upload")
    if st.button("Check photo", type="primary", disabled=f_photo is None):
        try:
            st.session_state["photo_result"] = service.check_photo(principal, f_photo.getvalue())
        except Exception as exc:  # noqa: BLE001
            st.session_state.pop("photo_result", None)
            show_error(exc)
    photo_result = st.session_state.get("photo_result")
    if photo_result is not None:
        if photo_result.tamper_verdict == "TAMPERED":
            st.error(
                f"🔴 **CNN: likely TAMPERED** · probability {photo_result.tamper_probability:.0%}. "
                "The photo may be a screen re-capture, edited, pasted or low-resolution copy."
            )
        else:
            st.success(
                f"🟢 **CNN: looks GENUINE** · tamper probability {photo_result.tamper_probability:.0%}"
            )
        worst = [s for s in photo_result.signals if s.severity != "OK"]
        if worst:
            st.warning(f"{len(worst)} photo check(s) raised a signal.")
        else:
            st.info("Quality and reuse checks passed.")
        tm = service.tamper_detector().metrics
        if tm:
            st.caption(
                f"CNN trained on {tm['samples']} synthetic images. Holdout accuracy "
                f"{tm['holdout_accuracy']:.0%}, tamper recall {tm['holdout_tamper_recall']:.0%}, "
                f"precision {tm['holdout_tamper_precision']:.0%}. Synthetic data only: "
                "not validated on real submitted photos."
            )
        st.write(f"{photo_result.format} {photo_result.width}×{photo_result.height} · sha256 `{photo_result.sha256}`")
        st.dataframe(
            pd.DataFrame([{"Severity": f"{PHOTO_ICON[s.severity]} {s.severity}", "Check": s.code, "Finding": s.message}
                          for s in photo_result.signals]),
            hide_index=True,
            use_container_width=True,
        )
        if f_photo is not None:
            st.image(f_photo, width=260)
