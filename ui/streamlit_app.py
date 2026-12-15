"""Compliance Officer HITL dashboard. Run: streamlit run ui/streamlit_app.py"""
import os

import httpx
import streamlit as st

API = os.getenv("API_BASE_URL", "http://localhost:8000")
USERS = {"inv-001": "Investigator One (ACC-9042, ACC-7731)", "inv-002": "Investigator Two (ACC-5520, ACC-3108)",
         "co-001": "Compliance Officer (all accounts)", "co-002": "Compliance Officer Two (all accounts)"}

st.set_page_config(page_title="AML/KYC Investigation Copilot", layout="wide")
st.title("AML/KYC Investigation Copilot")
st.caption("AI-generated drafts only. Nothing is filed or frozen without Compliance Officer approval.")


def call(method: str, path: str, token: str, **kw):
    r = httpx.request(method, f"{API}{path}", headers={"Authorization": f"Bearer {token}"}, timeout=90, **kw)
    return r


with st.sidebar:
    sub = st.selectbox("Sign in as", list(USERS), format_func=lambda k: USERS[k])
    if st.session_state.get("sub") != sub:
        st.session_state.clear()
        st.session_state["sub"] = sub
        st.session_state["token"] = httpx.post(f"{API}/api/v1/dev/token", json={"sub": sub}).json()["access_token"]
    token = st.session_state["token"]
    h = httpx.get(f"{API}/healthz").json()
    st.metric("LLM circuit breaker", h["circuit_breaker"])
    st.write(f"Primary: `{h['primary_model']}`  \nFallback: `{h['fallback_model']}`")
    with st.expander("24 guardrail controls"):
        c = call("GET", "/api/v1/controls", token).json()
        st.write(f"**{c['passed']}/{c['total']} passing**")
        for x in c["controls"]:
            st.write(("✅ " if x["passed"] else "❌ ") + f"{x['id']}. {x['control']}")

accounts = call("GET", "/api/v1/accounts", token).json()["accounts"]
col1, col2 = st.columns([2, 1])
account = col1.selectbox("Account", accounts)
days = col2.number_input("Days", 1, 365, 30)
notes = st.text_area("Investigator notes (optional — PII is masked before any LLM call)", height=80)

if st.button("Run investigation", type="primary"):
    r = call("POST", "/api/v1/investigate", token, json={"account_id": account, "days": int(days), "investigator_notes": notes})
    if r.status_code == 200:
        st.session_state["draft"] = r.json()
    else:
        st.session_state.pop("draft", None)
        st.error(f"{r.json().get('code')}: {r.json().get('error')}")

d = st.session_state.get("draft")
if d:
    st.warning(d["ai_label"])
    a, b, c, e = st.columns(4)
    a.metric("Risk score", d["risk_score"])
    b.metric("Provider", d["provider"])
    c.metric("PII redactions", d["redactions"])
    e.metric("Grounded", "yes" if d["groundedness"].get("grounded") else "NO")

    st.subheader("Anomalies")
    for an in d["anomalies"]:
        with st.expander(f"{an['severity']} · {an['type']} · ${an['total_amount']:,.2f}", expanded=True):
            st.write(an["description"])
            st.dataframe([{"txn_id": x["txn_id"], "timestamp": x["timestamp"], "amount": x["amount"],
                           "channel": x["channel"], "counterparty": x["counterparty"], "memo": x["memo"]}
                          for x in an["evidence"]], use_container_width=True)
    st.subheader("Sanctions / PEP screening")
    st.dataframe(d["sanctions"] or [{"result": "no potential matches"}], use_container_width=True)

    k = d.get("kyc")
    if k:
        st.subheader(f"KYC screening — {k['overall']} (score {k['kyc_risk_score']})")
        st.caption(f"{k['customer_id']} · {k['customer_name']} · {k['address']} · {k['images_checked']} image(s) checked")
        t_name, t_addr, t_img = st.tabs(["Name screening", "Address screening", "Image screening"])
        for tab, check in ((t_name, "NAME"), (t_addr, "ADDRESS"), (t_img, "IMAGE")):
            with tab:
                rows = [f for f in k["findings"] if f["check"] == check]
                if rows:
                    st.dataframe([{"rule": f["rule"], "severity": f["severity"], "detail": f["detail"]} for f in rows],
                                 use_container_width=True)
                else:
                    st.success("No findings")
        for f in k["findings"]:
            if f["check"] == "PROFILE":
                st.warning(f["detail"])

    st.subheader("SAR narrative (5Ws)")
    n = d["narrative"]
    for k in ("who", "what", "when", "where", "why"):
        st.markdown(f"**{k.title()}** — {n[k]}")
    st.caption("Cited txn_ids: " + ", ".join(n["cited_txn_ids"]))
    st.caption("Guardrail events: " + ", ".join(d["guardrail_events"]))

    st.subheader(f"Compliance decision — status: {d['status']}")
    comment = st.text_input("Comment")
    c1, c2 = st.columns(2)
    for col, action, label in ((c1, "approve", "Approve for filing (HITL)"), (c2, "reject", "Reject draft")):
        if col.button(label, key=action):
            r = call("POST", f"/api/v1/drafts/{d['draft_id']}/decision", token, json={"decision": action, "comment": comment})
            if r.status_code == 200:
                st.session_state["draft"] = r.json()
                st.rerun()
            else:
                st.error(f"{r.json().get('code')}: {r.json().get('error')}")
    st.info("Approving marks the draft ready for the system of record. This application never files a SAR or freezes an account.")
