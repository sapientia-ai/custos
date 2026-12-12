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
| `framework_search` | GraphRAG search over the framework packs |
| `run_sast_scan` | Bandit + secret and prompt-concatenation checks on a workspace folder |
| `run_sca_scan` | pip-audit on pinned requirements (cached fixture if offline, labelled) |
| `lookup_findings` | Stored findings filtered by level / severity |

Try: "scan the vulnus code", "check vulnus dependencies", "which controls relate to prompt injection", "show high findings".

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
- Day 3: red-team probes with authorization, governance intake, mapping, risk scoring.
- Day 4: remediation, review tabs, report export.
- Day 5: failure tests, diagram, demo, submission.
