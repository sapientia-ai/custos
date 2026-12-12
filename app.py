"""Custos control desk: Streamlit chat with Praetor, tool-call visibility and a findings table."""
import asyncio
import json
import uuid

import pandas as pd
import streamlit as st

import agent
import config
import db
from schemas import risk_for

st.set_page_config(page_title="Custos", page_icon="🛡️", layout="wide")

# --- State ---
if "thread_id" not in st.session_state:
    st.session_state.thread_id = str(uuid.uuid4())
    st.session_state.messages = []
conn = db.connect()


def show_steps(steps):
    if steps:
        with st.expander(f"Tool calls ({len(steps)})"):
            for s in steps:
                st.markdown(f"**{s['tool']}** `{json.dumps(s['args'])}`")
                st.code(s["result"][:1500], language="json")


# --- Sidebar ---
with st.sidebar:
    st.title("Custos")
    st.caption("AI governance & red-team assurance")
    st.write(f"**Mode:** {'Mock (rule-based router)' if config.MOCK else 'LLM · ' + config.MODEL_NAME}")
    st.write(f"**LangSmith tracing:** {'On' if config.TRACING else 'Off'}")
    st.write(f"**Target:** {config.VULNUS_URL}")
    st.caption(f"Thread {st.session_state.thread_id[:8]}")
    if st.button("Reset conversation"):
        st.session_state.thread_id = str(uuid.uuid4())
        st.session_state.messages = []
        st.rerun()

chat_tab, findings_tab, report_tab = st.tabs(["Chat", "Findings", "Report"])

# --- Chat ---
with chat_tab:
    for m in st.session_state.messages:
        with st.chat_message(m["role"]):
            (st.error if m.get("error") else st.write)(m["content"])
            show_steps(m.get("steps"))
    if prompt := st.chat_input("Ask Praetor, e.g. 'Scan the vulnus code'"):
        st.session_state.messages.append({"role": "user", "content": prompt})
        db.audit(conn, "user", "chat", {"thread": st.session_state.thread_id, "message": prompt})
        try:
            with st.spinner("Praetor is working..."):
                result = asyncio.run(agent.run_turn(prompt, st.session_state.thread_id))
            st.session_state.messages.append({"role": "assistant", "content": result["reply"], "steps": result["steps"]})
        except Exception as e:
            db.audit(conn, "praetor", "error", {"error": str(e)})
            st.session_state.messages.append({"role": "assistant", "content": f"Praetor error: {e}", "error": True})
        st.rerun()

# --- Findings ---
with findings_tab:
    findings = db.list_findings(conn)
    if findings:
        rows = [{"id": f.id, "level": f.level, "severity": f.severity, "risk": risk_for(f).score, "band": risk_for(f).band,
                 "title": f.title, "evidence": f.evidence, "controls": ", ".join(f.control_ids), "status": f.status.value,
                 "tool": f.source_tool} for f in findings]
        st.dataframe(pd.DataFrame(rows).sort_values("risk", ascending=False), width="stretch", hide_index=True)
    else:
        st.info("No findings yet. Ask Praetor to scan a target.")

# --- Report ---
with report_tab:
    st.info("Report export arrives on Day 4.")
