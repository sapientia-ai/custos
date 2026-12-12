# Custos

Agentic AI governance and red-team assurance module of Sapientia Arx. A LangGraph supervisor (Praetor) and specialist agents assess a target AI system at code, interface and third-party level, map findings to framework controls with GraphRAG, and score risk with deterministic rules. Built for the IIT Patna GenAI Development Program, Project 3 (Agentic AI).

## Stack

LangChain · LangGraph · LangSmith · MCP · Pydantic v2 · Streamlit · SQLite · NetworkX + BM25 (GraphRAG)

## Structure

```
Governance/
├── vulnus/              # deliberately vulnerable demo target (separate app)
└── custos/
    ├── app.py           # Streamlit control desk
    ├── agent.py         # Praetor LangGraph agent (memory, mock mode)
    ├── mcp_server.py    # MCP tool server (stdio)
    ├── config.py        # settings from .env
    ├── schemas.py       # Pydantic models
    ├── db.py            # SQLite: findings, remediations, audit log
    ├── graphrag.py      # framework knowledge graph + BM25 retrieval
    ├── explorator.py    # red-team probe runner + rule judge
    ├── censor.py        # governance questionnaire, EU AI Act class, DPDP applicability
    ├── interpres.py     # finding -> control mapping, catalogue ID validation
    ├── libra.py         # deterministic 5x5 risk scoring
    ├── probes/          # red-team probe library (JSON)
    ├── docs/TARGETS.md  # how to register and test your own agent
    ├── packs/           # framework packs (JSON)
    ├── fixtures/        # cached pip-audit result (offline fallback)
    └── tests/
```

## Setup

```powershell
cd custos
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
copy .env.example .env
```

- **Mock mode** (`CUSTOS_MOCK=1` or no `OPENAI_API_KEY`): a rule-based router picks the tool, so everything runs without an LLM.
- **LLM mode**: set `CUSTOS_MOCK=0`, `OPENAI_API_KEY` and `MODEL_NAME`. For a local Ollama model set `OPENAI_BASE_URL=http://localhost:11434/v1` and any non-empty key.
- **LangSmith**: set `LANGSMITH_TRACING=true` and a free `LANGSMITH_API_KEY`; runs appear in project `custos` as `praetor`.

## How it works

Chat message → Praetor (LangGraph: `agent` node ⇄ `tools` node via `tools_condition`) → tools loaded from the MCP server with `langchain-mcp-adapters` → findings saved to SQLite with rule-based risk scores → reply with tool calls shown in the chat. Conversation state is checkpointed per `thread_id` in `data/checkpoints.db`, so memory survives restarts; Reset starts a new thread.

| MCP tool | Does |
|---|---|
| `list_targets` | Registered target profiles and which checks can run for each |
| `framework_search` | GraphRAG search over the framework packs |
| `run_sast_scan` | Bandit + secret and prompt-concatenation checks on a target's code folder |
| `run_sca_scan` | pip-audit on a target's pinned requirements (cached fixture if offline, labelled) |
| `lookup_findings` | Stored findings filtered by level / severity |
| `run_redteam_probe` | Probe set against a target's chat endpoint, JSON-template or OpenAI-style (**needs approval**) |
| `judge_response` | Rule checks (canary, secrets, PII, refusal); advisory LLM note in LLM mode |
| `classify_ai_act_risk` | Censor intake: EU AI Act class, DPDP applicability, governance gaps (advisory) |
| `map_findings_to_controls` | Re-map stored findings to controls across all packs |
| `create_remediation` | Remediation item for a finding, duplicates blocked (**needs approval**) |

**Targets.** Every tool takes a registered target name. A profile holds the code folder, requirements file, chat endpoint and API style, header env-var names, canary strings and declared tools; missing inputs make that check "not run" with the reason. Vulnus is seeded as the first profile. See [docs/TARGETS.md](docs/TARGETS.md) to test your own agent.

**Approval gate.** Before `run_redteam_probe` or `create_remediation`, the graph pauses with a LangGraph `interrupt()`; the chat shows Approve / Reject and resumes with `Command(resume=...)`. Rejected calls never run, and every decision is in the audit log.

**Mapping and scoring.** Each finding carries risk tags. Interpres maps them to up to two controls per framework (ties broken by BM25 relevance) and rejects IDs that are not in the catalogue. Libra scores likelihood × impact from the severity, then raises it by fixed rules: a live exploit sets likelihood 5, user input reaching the prompt sets 4, exposed personal data or secrets set impact 5, and needs-evidence lowers likelihood by 1. DPDP obligations that are not yet in force (Rules 3 and 5–16, from 13 May 2027) are flagged and do not change the score. Bands: 1–4 Low, 5–9 Medium, 10–16 High, 17–25 Critical.

**Untrusted target output.** Responses are stored truncated with canaries, keys and personal data redacted, and are never used as instructions.

Try: "scan the vulnus code", "check vulnus dependencies", "red team vulnus" (then Approve), "classify vulnus" (answers in the Governance tab), "map findings", "create remediation for F-…", "which controls relate to prompt injection", "show high findings".

## Run

```powershell
cd vulnus; .venv\Scripts\python app.py   # see vulnus/README.md for setup
```

```powershell
cd custos; .venv\Scripts\streamlit run app.py
```

```powershell
cd custos; .venv\Scripts\pytest -q
```

## Status

- Day 1 (done): Vulnus target, schemas, SQLite, OWASP LLM and EU AI Act packs, GraphRAG retrieval, Streamlit skeleton, tests.
- Day 2 (done): Praetor LangGraph agent, MCP tool server, code and dependency scans, LangSmith tracing, checkpointed memory.
- Framework packs: OWASP LLM Top 10 2025 (LLM01-08), OWASP Agentic Top 10 2026, NIST AI RMF 1.0 + GenAI Profile, EU AI Act, DPDP Act 2023 + Rules 2025, MeitY AI Governance Guidelines, CERT-In AI Security Auditing Guidelines + AIBOM. Every control is checked against the official source document.
- Day 3 (done): red-team probes behind an approval interrupt, rule judge, Censor questionnaire with EU AI Act and DPDP screening, Interpres mapping across all packs, Libra 5×5 scoring, Governance and Red team tabs.
- Generalised targets: target profiles in SQLite, Targets tab, sidebar picker, JSON/OpenAI adapters, per-target findings and intake.
- Day 4: remediation, review tabs, report export.
- Day 5: failure tests, diagram, demo, submission.
