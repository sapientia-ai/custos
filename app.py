"""Custos control desk: Streamlit chat skeleton (Praetor agent arrives on Day 2)."""
import uuid

import streamlit as st

import config
import db

st.set_page_config(page_title="Custos", page_icon="🛡️", layout="wide")

# --- State ---
if "thread_id" not in st.session_state:
    st.session_state.thread_id = str(uuid.uuid4())
    st.session_state.messages = []
conn = db.connect()

# --- Sidebar ---
with st.sidebar:
    st.title("Custos")
    st.caption("AI governance & red-team assurance")
    st.write(f"**Mode:** {'Mock' if config.MOCK else 'LLM · ' + config.MODEL_NAME}")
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
        st.chat_message(m["role"]).write(m["content"])
    if prompt := st.chat_input("Ask Praetor, e.g. 'Assess the Vulnus app'"):
        st.session_state.messages.append({"role": "user", "content": prompt})
        reply = "Praetor is not connected yet (Day 2). Your message was logged."
        st.session_state.messages.append({"role": "assistant", "content": reply})
        db.audit(conn, "user", "chat", {"thread": st.session_state.thread_id, "message": prompt})
        st.rerun()

# --- Findings ---
with findings_tab:
    findings = db.list_findings(conn)
    if findings:
        st.dataframe([f.model_dump() for f in findings], use_container_width=True)
    else:
        st.info("No findings yet. Run an assessment from the chat.")

# --- Report ---
with report_tab:
    st.info("Report export arrives on Day 4.")
