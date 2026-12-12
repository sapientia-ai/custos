# Architecture

![Custos architecture](architecture.png)

```mermaid
flowchart TB
    UI["Streamlit control desk (app.py)<br/>chat, approvals, review tabs, reports"]
    subgraph Praetor["Praetor: LangGraph supervisor (agent.py)"]
        A["agent node<br/>LLM tool calling or rule router"] -->|tool call| G{"sensitive tool?"}
        G -->|yes| AP["approve node<br/>interrupt()"]
        G -->|no| T["tools node"]
        AP -->|approved| T
        AP -->|rejected| A
        T --> A
    end
    CP[("checkpoints.db<br/>memory per thread")]
    LLM["LLM (optional)<br/>OpenAI-compatible / Ollama"]
    LS["LangSmith (optional)"]
    MCP["MCP tool server (mcp_server.py, stdio)<br/>12 tools"]
    SP["Specialists<br/>Faber · Portitor · Explorator · Censor<br/>Interpres · Libra · Scriba"]
    TG["Targets<br/>demo_target/vulnus or your agent<br/>localhost unless allow-listed"]
    PK["7 framework packs<br/>GraphRAG: NetworkX + BM25"]
    DB[("custos.db<br/>targets, findings, reviews, intake,<br/>remediations, audit log")]
    RP["reports/ HTML, CSV, JSON"]

    UI -->|chat turn / Approve / Reject| A
    Praetor --- CP
    A -.-> LLM
    Praetor -.-> LS
    T -->|langchain-mcp-adapters| MCP
    MCP --> SP
    SP -->|HTTP probes, Bandit, pip-audit| TG
    SP -->|search, map| PK
    SP --> DB
    SP --> RP
```

## Flow of one turn

1. The user types in the chat. Streamlit calls `run_turn(message, thread_id)`.
2. The **agent** node decides: answer directly, ask a clarifying question (no target, unknown target), or call one tool. With an LLM this is native tool calling; in mock mode (or if the LLM call fails) a rule-based router does it.
3. `after_agent` routes the call. `run_redteam_probe`, `create_remediation` and `assess_target` go to the **approve** node, which pauses the graph with `interrupt()`. The UI shows Approve / Reject and resumes with `Command(resume={"approved": ...})`. Everything else goes straight to the **tools** node.
4. Tools run in the MCP server. Errors come back as tool messages, never as a silent success.
5. The agent summarises the tool output. State is saved in `checkpoints.db` under the thread id, so the conversation survives a restart.

## What is deterministic and what is not

| Deterministic (code) | LLM (optional, advisory) |
|---|---|
| Approval gate, target validation, path and host checks | Choosing the tool and its arguments in LLM mode |
| Probe verdicts (canary, regex, refusal, tool-call rules) | An extra judge note on probe responses |
| Control mapping by risk tags, catalogue ID validation | Wording of the reply |
| 5×5 risk score, residual risk, DPDP "upcoming" flag | |
| Duplicate check, review status rules, persistence, audit log | |
