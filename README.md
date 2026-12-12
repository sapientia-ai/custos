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
    ├── config.py        # settings from .env
    ├── schemas.py       # Pydantic models
    ├── db.py            # SQLite: findings, remediations, audit log
    ├── graphrag.py      # framework knowledge graph + BM25 retrieval
    ├── packs/           # framework packs (JSON)
    └── tests/
```

## Setup

```powershell
cd custos
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
copy .env.example .env
```

Leave `CUSTOS_MOCK=1` to run without an LLM. For LangSmith tracing add a free `LANGSMITH_API_KEY`.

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
- Day 2: Praetor LangGraph agent, MCP tool server, LangSmith tracing, memory.
- Day 3: red-team probes with authorization, governance intake, mapping, risk scoring.
- Day 4: remediation, review tabs, report export.
- Day 5: failure tests, diagram, demo, submission.
