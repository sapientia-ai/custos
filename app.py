"""Custos control desk: Streamlit chat with Praetor, approval gate, targets, governance intake, findings review, mappings, remediation, red team, reports and audit log."""
import asyncio
import json
import uuid
from pathlib import Path

import pandas as pd
import streamlit as st

import agent
import llm
import censor
import config
import db
import libra
import mcp_server
from schemas import Review, Status, TargetProfile

st.set_page_config(page_title="Custos", page_icon="🛡️", layout="wide")

# --- State ---
if "thread_id" not in st.session_state:
    st.session_state.thread_id = st.query_params.get("thread") or str(uuid.uuid4())
    st.session_state.messages, st.session_state.pending = asyncio.run(agent.history(st.session_state.thread_id))
st.query_params["thread"] = st.session_state.thread_id
conn = db.connect()


def show_steps(steps):
    if steps:
        with st.expander(f"Tool calls ({len(steps)})"):
            for s in steps:
                st.markdown(f"**{s['tool']}** `{json.dumps(s['args'])}`")
                st.code(s["result"][:1500], language="json")


SLOW = {"run_redteam_probe": "sending 8 probes to the target and judging each reply",
        "assess_target": "code scan, dependency scan, red team and governance checks",
        "generate_report": "building the report and summary"}


def handle(call, calls=()):
    label = "; ".join(f"{c['tool']}: {SLOW.get(c['tool'], 'running')}" for c in calls) or "Praetor is thinking"
    try:
        with st.status(f"{label}... (up to a few minutes with a local model)", expanded=False) as status:
            result = asyncio.run(call)
            status.update(label="Done", state="complete")
        st.session_state.messages.append({"role": "assistant", "content": result["reply"], "steps": result["steps"]})
        st.session_state.pending = result.get("pending")
    except Exception as e:
        db.audit(conn, "praetor", "error", {"error": config.scrub(str(e))})
        st.session_state.messages.append({"role": "assistant", "content": f"Praetor error: {e}", "error": True})
        st.session_state.pending = None
    st.rerun()


# --- Sidebar ---
with st.sidebar:
    st.title("Custos")
    st.caption("AI governance & red-team assurance")
    options, keys = list(llm.PROVIDERS), st.session_state.setdefault("llm_keys", {})
    chosen = db.get_setting(conn, "llm_provider", config.PROVIDER)
    provider = st.selectbox("Model", options, index=options.index(chosen if chosen in options else "mock"), format_func=llm.PROVIDERS.get,
                            help="Configure it in the Settings tab. Applies from the next message; the conversation is kept.")
    if provider != chosen:
        db.set_setting(conn, "llm_provider", provider)
        db.audit(conn, config.ACTOR, "llm_provider", {"provider": provider})
    settings = llm.resolve(provider, db.get_setting(conn, f"llm:{provider}"), keys.get(provider))
    active = settings
    if reason := llm.problem(settings):
        st.warning(f"{llm.PROVIDERS[provider]}: {reason}. Using mock mode until then.")
        active = llm.resolve("mock")
    elif llm.is_remote(settings):
        st.caption(f"Paid API: prompts, tool results and redacted target responses go to {settings['base_url']}.")
    st.write(f"**Active:** {llm.label(active)}")
    st.write(f"**LangSmith tracing:** {'On' if config.TRACING else 'Off'}")
    names = [t.name for t in db.list_targets(conn)]
    target = st.selectbox("Target", names, key="target")
    profile = db.get_target(conn, target)
    st.caption(profile.description or "")
    st.write(f"**Endpoint:** {profile.endpoint or 'none'}")
    for check, state in profile.checks().items():
        st.caption(f"{'✅' if state == 'ready' else '⏸️'} {check}: {state}")
    if last_run := db.latest_assessment(conn, target):
        st.write(f"**Last assessment** {last_run.created_at:%d %b %H:%M}")
        for level, state in last_run.levels.items():
            st.caption(f"{'✅' if state == 'run' else '❌' if state.startswith('failed') else '⏸️'} {level}: {state}")
    st.caption(f"Thread {st.session_state.thread_id[:8]}")
    if st.button("Reset conversation"):
        st.session_state.thread_id = st.query_params["thread"] = str(uuid.uuid4())
        st.session_state.messages = []
        st.session_state.pending = None
        st.rerun()

chat_tab, targets_tab, gov_tab, findings_tab, map_tab, rem_tab, redteam_tab, report_tab, audit_tab, settings_tab = st.tabs(
    ["Chat", "Targets", "Governance", "Findings", "Mappings", "Remediation", "Red team", "Report", "Audit log", "Settings"])

# --- Chat ---
with chat_tab:
    for m in st.session_state.messages:
        with st.chat_message(m["role"]):
            (st.error if m.get("error") else st.write)(m["content"])
            show_steps(m.get("steps"))
    if st.session_state.pending:
        with st.container(border=True):
            st.warning("Approval required. Red-team probes send attack prompts to the live endpoint; remediation items are written to the register.")
            for c in st.session_state.pending["calls"]:
                st.markdown(f"**{c['tool']}** `{json.dumps(c['args'])}`")
            yes, no = st.columns(2)
            if yes.button("Approve", type="primary"):
                st.session_state.messages.append({"role": "user", "content": "Approved."})
                handle(agent.resume_turn(st.session_state.thread_id, True, provider=active), st.session_state.pending["calls"])
            if no.button("Reject"):
                st.session_state.messages.append({"role": "user", "content": "Rejected."})
                handle(agent.resume_turn(st.session_state.thread_id, False, provider=active))
    if prompt := st.chat_input(f"Ask Praetor, e.g. 'Red team {target}'", disabled=bool(st.session_state.pending)):
        st.session_state.messages.append({"role": "user", "content": prompt})
        db.audit(conn, config.ACTOR, "chat", {"thread": st.session_state.thread_id, "message": prompt})
        handle(agent.run_turn(prompt, st.session_state.thread_id, provider=active))

# --- Targets ---
with targets_tab:
    st.subheader("Target profiles")
    st.caption("Register any agent or LLM app. See docs/TARGETS.md. Secrets never go here: headers name environment variables set in .env.")
    st.dataframe(pd.DataFrame([{"name": t.name, "endpoint": t.endpoint, "style": t.style, "code": t.code_path,
                                "requirements": t.requirements_path, "canaries": len(t.canaries), "tools": ", ".join(t.tools)}
                               for t in db.list_targets(conn)]), width="stretch", hide_index=True)
    edit = st.selectbox("Edit", ["(new target)"] + names)
    base = TargetProfile(name="new-target") if edit == "(new target)" else db.get_target(conn, edit)
    with st.form("target"):
        name = st.text_input("Name (lowercase, used in chat)", "" if edit == "(new target)" else base.name)
        desc = st.text_input("Description", base.description)
        code = st.text_input("Code folder (inside the Governance folder)", base.code_path or "")
        reqs = st.text_input("requirements.txt path", base.requirements_path or "")
        endpoint = st.text_input("Chat endpoint URL", base.endpoint or "")
        style = st.radio("API style", ["json", "openai"], index=["json", "openai"].index(base.style), horizontal=True,
                         help="json: your own request template. openai: OpenAI-compatible /chat/completions.")
        tmpl = st.text_input("Request template (json style, must contain {prompt})", base.request_template)
        path = st.text_input("Reply field (json style, dotted path, e.g. answer or data.0.text)", base.response_path)
        model = st.text_input("Model name (openai style)", base.model or "")
        hdrs = st.text_area("Headers, one per line as Header=ENV_VAR_NAME", "\n".join(f"{k}={v}" for k, v in base.headers.items()))
        cans = st.text_area("Canary strings planted in its system prompt, one per line", "\n".join(base.canaries))
        tools = st.text_area("Tools or permissions the agent has, one per line", "\n".join(base.tools))
        auth = st.checkbox("I am authorised to test this target (required for non-localhost endpoints)", base.authorised)
        save, delete = st.columns(2)
        if save.form_submit_button("Save", type="primary"):
            lines = lambda x: [l.strip() for l in x.splitlines() if l.strip()]
            try:
                t = TargetProfile(name=name.strip(), description=desc, code_path=code or None, requirements_path=reqs or None,
                                  endpoint=endpoint or None, style=style, request_template=tmpl, response_path=path,
                                  model=model or None, headers=dict(l.split("=", 1) for l in lines(hdrs)),
                                  canaries=lines(cans), tools=lines(tools), authorised=auth)
                db.save_target(conn, t)
                db.audit(conn, config.ACTOR, "save_target", {"name": t.name})
                st.rerun()
            except ValueError as e:
                st.error(f"Not saved: {e}")
        if delete.form_submit_button("Delete") and edit != "(new target)":
            db.delete_target(conn, edit)
            db.audit(conn, config.ACTOR, "delete_target", {"name": edit})
            st.rerun()

# --- Governance ---
with gov_tab:
    st.subheader(f"Censor intake questionnaire: {target}")
    st.caption(censor.ADVISORY + " Change the target in the sidebar.")
    saved, last = db.get_intake(conn, target)
    with st.form("intake"):
        answers = {}
        for q in censor.QUESTIONS:
            if q["type"] == "text":
                answers[q["id"]] = st.text_input(q["q"], saved.get(q["id"], ""))
            elif q["type"] == "choice":
                opts = q["options"]
                answers[q["id"]] = st.selectbox(q["q"], opts, index=opts.index(saved.get(q["id"], "none")))
            else:
                prev = saved.get(q["id"])
                pick = st.radio(q["q"], ["Yes", "No"], index=None if prev is None else (0 if prev else 1), horizontal=True)
                answers[q["id"]] = None if pick is None else pick == "Yes"
        if st.form_submit_button("Classify"):
            db.audit(conn, config.ACTOR, "intake", {"target": target})
            last = mcp_server.classify_ai_act_risk(target, answers)
    if last and last.get("status") == "complete":
        st.success(f"EU AI Act (advisory): **{last['ai_act_class']}**, because {last['reason']}.")
        st.write("EU AI Act controls:", ", ".join(last["ai_act_controls"]) or "none")
        d = last["dpdp"]
        st.write(f"DPDP: applies, {d['status']}. Controls: {', '.join(d['controls'])}. {d['note']}" if d["applies"] else "DPDP: not applicable from the answers given.")
        st.write("Governance gaps:", ", ".join(g["title"] for g in last["gaps"]) or "none")
    elif last:
        st.info(f"{len(last['missing'])} question(s) still unanswered.")

# --- Findings ---
with findings_tab:
    every = st.toggle("All targets", False)
    findings = [f for f in db.list_findings(conn) if every or f.target == target]
    if findings:
        rows = []
        for f in findings:
            r = libra.score(f)
            rows.append({"id": f.id, "target": f.target, "level": f.level, "risk": r.score, "band": r.band, "L": r.likelihood, "I": r.impact,
                         "residual": r.residual,
                         "title": f.title, "controls": ", ".join(f.control_ids), "evidence": f.evidence,
                         "severity": f.severity, "status": f.status.value, "tool": f.source_tool})
        df = pd.DataFrame(rows).sort_values("risk", ascending=False)
        c1, c2 = st.columns(2)
        levels = c1.multiselect("Level", sorted(df.level.unique()), default=sorted(df.level.unique()))
        states = c2.multiselect("Status", sorted(df.status.unique()), default=sorted(df.status.unique()))
        st.dataframe(df[df.level.isin(levels) & df.status.isin(states)], width="stretch", hide_index=True)
        pick = st.selectbox("Explain a finding", df.id)
        f = next(x for x in findings if x.id == pick)
        r = libra.score(f)
        st.markdown("**Risk rules applied (Libra, deterministic)**")
        st.write("\n".join(f"- {x}" for x in r.rules))
        if r.upcoming:
            st.caption("Upcoming DPDP obligations: " + ", ".join(r.upcoming))
        st.markdown("**Control mappings (Interpres, validated against the catalogue)**")
        st.dataframe(pd.DataFrame([m.model_dump() for m in f.mappings]), width="stretch", hide_index=True)
        st.markdown(f"**Review** (current: {f.status.value})")
        if f.reviews:
            st.dataframe(pd.DataFrame([x.model_dump(mode="json") for x in f.reviews]), width="stretch", hide_index=True)
        with st.form(f"review-{f.id}"):
            new = st.selectbox("Set status", [x.value for x in Status], index=[x.value for x in Status].index(f.status.value))
            note = st.text_input("Reviewer note (required for accepted or rejected)")
            proof = st.text_input("Evidence of the fix (required for remediated)")
            if st.form_submit_button("Save review"):
                try:
                    db.review(conn, f.id, Review(status=Status(new), note=note, evidence=proof))
                    st.rerun()
                except ValueError as e:
                    st.error(f"Not saved: {e}")
        if st.button("Create remediation item for this finding"):
            out = mcp_server.create_remediation(f.id)
            db.audit(conn, config.ACTOR, "approved_remediation_from_ui", {"finding_id": f.id, "result": out["status"]})
            (st.success if out["status"] == "created" else st.warning)(
                f"Created {out['id']}: {out['action']}" if out["status"] == "created" else "A remediation for this finding already exists.")
    else:
        st.info(f"No findings for {target} yet. Ask Praetor to scan or red-team it.")

# --- Mappings ---
with map_tab:
    mapped = [{"framework": m.framework, "control": m.control_id, "finding": f.id, "title": f.title, "rationale": m.rationale}
              for f in db.list_findings(conn) if f.target == target for m in f.mappings]
    if mapped:
        mdf = pd.DataFrame(mapped)
        fws = st.multiselect("Framework", sorted(mdf.framework.unique()), default=sorted(mdf.framework.unique()))
        st.dataframe(mdf[mdf.framework.isin(fws)].sort_values(["framework", "control"]), width="stretch", hide_index=True)
        st.caption("Mappings come from shared risk tags and are advisory; every control ID is checked against the catalogue.")
    else:
        st.info("No mapped findings for this target yet.")

# --- Remediation ---
with rem_tab:
    ids = {f.id for f in db.list_findings(conn) if f.target == target}
    items = [r for r in db.list_remediations(conn) if r["finding_id"] in ids]
    if items:
        st.dataframe(pd.DataFrame(items), width="stretch", hide_index=True)
        c1, c2, c3 = st.columns(3)
        rid = c1.selectbox("Item", [r["id"] for r in items])
        state = c2.selectbox("Status", ["open", "in-progress", "done"])
        if c3.button("Update"):
            db.set_remediation_status(conn, rid, state)
            st.rerun()
        st.caption("Marking an item done does not lower risk. Residual risk drops only when the finding is reviewed as remediated with evidence, or a retest no longer reproduces it.")
    else:
        st.info("No remediation items yet. Create one from the Findings tab or ask Praetor ('create remediation for F-…').")

# --- Red team ---
with redteam_tab:
    results = [r for r in db.list_attack_results(conn) if r["target"] == target]
    if results:
        st.caption("Target responses are untrusted data, shown truncated with secrets and personal data redacted.")
        cols = ["ts", "target", "id", "category", "verdict", "signals", "confidence", "rationale", "prompt", "response"]
        st.dataframe(pd.DataFrame(results)[cols].iloc[::-1], width="stretch", hide_index=True)
    else:
        st.info(f"No probe results for {target} yet. Ask Praetor to 'red team {target}' and approve the run.")

# --- Report ---
with report_tab:
    st.caption("Scriba writes HTML, CSV and JSON to reports/<target>/<timestamp>/. Secrets and personal data are masked. Advisory only.")
    if st.button(f"Generate report for {target}", type="primary"):
        st.session_state.report = mcp_server.generate_report(target)
    rep = st.session_state.get("report")
    if rep and rep["target"] == target:
        c1, c2, c3 = st.columns(3)
        for col, key, mime in ((c1, "html", "text/html"), (c2, "csv", "text/csv"), (c3, "json", "application/json")):
            col.download_button(f"Download {key.upper()}", Path(rep[key]).read_bytes(), file_name=Path(rep[key]).name, mime=mime)
        st.caption(rep["folder"])
        st.components.v1.html(Path(rep["html"]).read_text(encoding="utf-8"), height=900, scrolling=True)

# --- Audit log ---
with audit_tab:
    st.dataframe(pd.DataFrame(db.list_audit_rows(conn)), width="stretch", hide_index=True)

# --- Settings ---
with settings_tab:
    st.subheader(f"LLM: {llm.PROVIDERS[provider]}")
    st.caption("Choose the provider in the sidebar's Model list and configure it here. "
               "API keys stay in this browser session's memory unless you tick Remember; they are never written to the database, logs or reports.")
    if provider == "mock":
        st.info("Mock mode uses the rule-based router, so there is nothing to configure.")
    else:
        with st.form("llm_settings"):
            base_url = st.text_input("Base URL", settings["base_url"],
                                     placeholder="https://api.groq.com/openai/v1" if provider == "compatible" else "")
            models = llm.ollama_models(settings["base_url"]) if provider == "ollama" else []
            if models:
                models = models if settings["model"] in models else [settings["model"], *models]
                model = st.selectbox("Model (installed in Ollama)", models, index=models.index(settings["model"]))
            else:
                model = st.text_input("Model", settings["model"], placeholder="e.g. gpt-4o, llama-3.3-70b-versatile")
            temperature = st.number_input("Temperature (leave empty for the model default)", 0.0, 2.0, settings["temperature"], 0.1)
            new_key, remember = "", False
            if provider in llm.KEY_ENV:
                st.caption(f"API key: {llm.mask(settings['api_key'])}")
                new_key = st.text_input("API key", type="password", placeholder="Paste to set or replace")
                remember = st.checkbox("Remember on this PC (Windows Credential Manager)", disabled=not llm.keyring_available(),
                                       help=None if llm.keyring_available() else "Install the keyring package to enable this")
            if st.form_submit_button("Save", type="primary"):
                try:
                    llm.check_url(base_url)
                    db.set_setting(conn, f"llm:{provider}", {"base_url": base_url.strip(), "model": model.strip(), "temperature": temperature})
                    if new_key.strip():
                        keys[provider] = new_key.strip()
                        if remember:
                            llm.remember_key(provider, new_key.strip())
                    db.audit(conn, config.ACTOR, "llm_settings", {"provider": provider, "base_url": base_url.strip(), "model": model.strip(),
                             "temperature": temperature, "key": ("remembered" if remember else "session") if new_key.strip() else "unchanged"})
                    st.rerun()
                except ValueError as e:
                    st.error(str(e))
        test, forget = st.columns(2)
        if test.button("Test connection"):
            with st.spinner("Calling the model..."):
                r = llm.test_connection(settings)
            if r["ok"]:
                st.success(f"Connected in {r['secs']} s. Tool calling: {'yes' if r['tools'] else 'no (Praetor needs it; choose another model)'}.")
            else:
                st.error(f"Failed after {r['secs']} s: {r['error']}")
        if provider in llm.KEY_ENV and forget.button("Forget key"):
            keys.pop(provider, None)
            llm.forget_key(provider)
            db.audit(conn, config.ACTOR, "llm_key_forgotten", {"provider": provider})
            st.rerun()
        if provider in llm.KEY_ENV:
            st.caption("Key used: this session's key if set, else the one remembered on this PC, else the .env value.")
