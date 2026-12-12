"""Praetor: LangGraph supervisor agent that calls Custos MCP tools, with SQLite-checkpointed memory and a mock mode."""
import json
import os
import sys
import uuid

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition

import config

SYSTEM = (
    "You are Praetor, lead auditor of Custos, an AI governance and red-team assurance tool. "
    "Use the tools to scan code, scan dependencies, search framework controls and look up findings. "
    "Answer directly when no tool is needed. If a required input such as a folder or file path is missing, ask for it. "
    "Cite control IDs only from tool output. Your output is advisory: never state that a system is compliant, certified or secure."
)
HELP = "I can scan a target's code, check its dependencies, search framework controls or show findings. Which would you like?"
TARGETS = ["vulnus"]


# --- Mock router ---
def _text(msg) -> str:
    c = msg.content
    return c if isinstance(c, str) else " ".join(b.get("text", "") for b in c if isinstance(b, dict))


def _target(messages) -> str | None:
    for m in reversed(messages):
        if isinstance(m, HumanMessage):
            for t in TARGETS:
                if t in _text(m).lower():
                    return t
    return None


def route(text: str, target: str | None) -> tuple[str, dict] | str:
    t = text.lower()
    if "finding" in t:
        level = next((l for l in ("code", "interface", "third_party", "governance") if l.replace("_", " ") in t), None)
        sev = next((s for s in ("critical", "high", "medium", "low") if s in t), None)
        return "lookup_findings", {k: v for k, v in {"level": level, "severity": sev}.items() if v}
    if any(w in t for w in ("control", "framework", "regulation", "owasp", "ai act", "relate", "map", "nist", "dpdp", "cert-in", "meity", "agentic")):
        return "framework_search", {"query": text, "k": 3}
    if any(w in t for w in ("depend", "librar", "requirement", "package", "supply chain")):
        return ("run_sca_scan", {"requirements_path": f"{target}/requirements.txt"}) if target else "Which target's requirements file should I check (e.g. vulnus)?"
    if any(w in t for w in ("scan", "code", "sast", "secret")):
        return ("run_sast_scan", {"path": target}) if target else "Which folder should I scan (e.g. vulnus)?"
    return HELP + (f" Noted target: {target}." if target else "")


def summarize(msg: ToolMessage) -> str:
    try:
        data = json.loads(_text(msg))
    except json.JSONDecodeError:
        return f"The tool reported a problem: {_text(msg)[:300]}"
    if msg.name == "framework_search":
        fmt = lambda cs: ", ".join(f"{c['id']} {c['title']}" for c in cs) or "none"
        return f"Closest controls: {fmt(data['matches'])}. Related via the graph: {fmt(data['related'])}. (Advisory; controls pending verification.)"
    rows = data.get("findings", [])
    head = {"run_sast_scan": f"Code scan of {data.get('path')}", "run_sca_scan": f"Dependency scan of {data.get('file')} [{data.get('source')}]",
            "lookup_findings": "Stored findings"}.get(msg.name, msg.name)
    lines = [f"- {f['band']} ({f['risk']}): {f['title']} at {f['evidence']} -> {', '.join(f['controls']) or 'no mapping'}" for f in rows]
    return f"{head}: {len(rows)} finding(s).\n" + "\n".join(lines)


async def mock_agent(state: MessagesState) -> dict:
    last = state["messages"][-1]
    if isinstance(last, ToolMessage):
        return {"messages": [AIMessage(summarize(last))]}
    decision = route(_text(last), _target(state["messages"]))
    if isinstance(decision, str):
        return {"messages": [AIMessage(decision)]}
    name, args = decision
    return {"messages": [AIMessage("", tool_calls=[{"name": name, "args": args, "id": f"call_{uuid.uuid4().hex[:8]}"}])]}


# --- LLM agent ---
def llm_agent(tools):
    from langchain_openai import ChatOpenAI
    llm = ChatOpenAI(model=config.MODEL_NAME, base_url=os.getenv("OPENAI_BASE_URL") or None).bind_tools(tools)

    async def agent(state: MessagesState) -> dict:
        return {"messages": [await llm.ainvoke([SystemMessage(SYSTEM), *state["messages"]])]}
    return agent


# --- Graph ---
def build_graph(tools, checkpointer, mock: bool = config.MOCK):
    g = StateGraph(MessagesState)
    g.add_node("agent", mock_agent if mock else llm_agent(tools))
    g.add_node("tools", ToolNode(tools, handle_tool_errors=True))
    g.add_edge(START, "agent")
    g.add_conditional_edges("agent", tools_condition)
    g.add_edge("tools", "agent")
    return g.compile(checkpointer=checkpointer)


async def load_tools():
    client = MultiServerMCPClient({"custos": {
        "transport": "stdio", "command": sys.executable, "args": [str(config.ROOT / "mcp_server.py")],
        "cwd": str(config.ROOT), "env": dict(os.environ)}})
    return await client.get_tools()


# --- Run ---
async def run_turn(message: str, thread_id: str, tools=None, mock: bool = config.MOCK) -> dict:
    tools = tools if tools is not None else await load_tools()
    config.CHECKPOINT_PATH.parent.mkdir(parents=True, exist_ok=True)
    cfg = {"configurable": {"thread_id": thread_id}, "run_name": "praetor", "tags": ["custos", "mock" if mock else "llm"]}
    async with AsyncSqliteSaver.from_conn_string(str(config.CHECKPOINT_PATH)) as saver:
        graph = build_graph(tools, saver, mock)
        before = len((await graph.aget_state(cfg)).values.get("messages", []))
        out = await graph.ainvoke({"messages": [HumanMessage(message)]}, cfg)
    new = out["messages"][before:]
    results = {m.tool_call_id: _text(m) for m in new if isinstance(m, ToolMessage)}
    steps = [{"tool": c["name"], "args": c["args"], "result": results.get(c["id"], "")}
             for m in new if isinstance(m, AIMessage) for c in m.tool_calls]
    return {"reply": _text(out["messages"][-1]), "steps": steps}


if __name__ == "__main__":
    import asyncio
    print(asyncio.run(run_turn(" ".join(sys.argv[1:]) or "hello", "cli"))["reply"])
