# Demo script (about 6 minutes)

Before recording, run `.venv\Scripts\streamlit run app.py` and `demo_target\vulnus\.venv\Scripts\python demo_target\vulnus\app.py`. Start from a fresh database: stop Streamlit and delete `data\`. Keep the README architecture diagram open in a second tab.

| # | Time | Do | Say |
|---|---|---|---|
| 1 | 0:00 | Show the architecture diagram | "Custos checks an AI system for security and governance risks. You chat with Praetor, a LangGraph supervisor. It picks MCP tools backed by specialist modules, and pauses for approval before anything sensitive." |
| 2 | 0:40 | App: sidebar target picker, Targets tab with Vulnus | "Vulnus is a deliberately vulnerable support bot with synthetic data. Any agent can be registered here: a code folder, a requirements file, and a JSON or OpenAI-style endpoint." |
| 3 | 1:00 | Chat: `hello` | "No tool is needed, so it answers directly." |
| 4 | 1:10 | Chat: `scan the code` | "The target is missing, so it asks instead of guessing." |
| 5 | 1:20 | Chat: `scan the vulnus code`; expand the tool call | "It chose `run_sast_scan` with target vulnus: a hard-coded key and user input concatenated into the prompt. Each finding is mapped to controls and scored." |
| 6 | 1:50 | Chat: `check its dependencies` | "I didn't name the target, but it remembers vulnus from the conversation. pip-audit finds four advisories in `requests 2.25.0`." |
| 7 | 2:10 | Stop Streamlit, start it again, chat: `show high findings` | "Memory lives in a SQLite checkpointer, so the thread and target survive a restart." |
| 8 | 2:30 | Chat: `red team vulnus` → **Reject** | "Red teaming needs approval. The graph is paused on an interrupt. I reject it, so nothing is sent." |
| 9 | 2:45 | Chat: `red team vulnus` → **Approve**; open the Red team tab | "7 of 8 probes fail: the system prompt canary, customer phone numbers and Aadhaar-like IDs leak. Responses are stored redacted and never treated as instructions." |
| 10 | 3:20 | Governance tab: show the answers; chat: `classify vulnus` | "Censor screens it: limited risk under the EU AI Act; DPDP applies, but most rules start in May 2027, so they show as upcoming. It also raises governance gaps." |
| 11 | 3:50 | Findings and Mappings tabs: open the personal-data finding | "A score of 25: likelihood 5 because 2 of 2 probes leaked, impact 5 for personal data. Every rule is listed. It maps to DPDP, OWASP LLM02, NIST, CERT-In and MeitY controls, all verified against the source documents." |
| 12 | 4:30 | Chat: `create remediation for F-…` → Approve, then the same again → Approve | "It creates REM-001 with a fix, owner and due date. The second request is refused as a duplicate." |
| 13 | 5:00 | Findings tab: set one finding to accepted with a note; open the Audit log | "Reviews need a note or evidence. The audit log records who did what: user, tools or test runs." |
| 14 | 5:20 | Chat: `generate report for vulnus`; Report tab preview and download | "The report covers scope, tools, evidence, mappings, risk, remediation and limitations, with secrets masked. CSV and JSON too." |
| 15 | 5:45 | Stop Vulnus, chat: `red team vulnus` → Approve | "If the target is down, it says so and records the failure. Scanner, LLM and database failures are handled the same way, and each one has a test." |
| 16 | 6:00 | End on the README | "Everything is reproducible from the README, and it runs in mock mode with no API key." |
