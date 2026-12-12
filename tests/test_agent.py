"""Day 2 tests: MCP tool functions, mock router and checkpointed memory."""
import asyncio
import json
import sys
from pathlib import Path

import pytest
from langchain_core.tools import tool
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import agent
import config
import mcp_server


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "custos.db")
    monkeypatch.setattr(config, "CHECKPOINT_PATH", tmp_path / "checkpoints.db")


# --- MCP tools ---
def test_sast_finds_planted_flaws():
    titles = [f["title"] for f in mcp_server.run_sast_scan("vulnus")["findings"]]
    assert "Hard-coded API key or secret" in titles
    assert "User input concatenated into the LLM prompt" in titles


def test_sast_rejects_path_outside_workspace():
    with pytest.raises(ValidationError):
        mcp_server.run_sast_scan("../Windows")


def test_framework_search_prompt_injection():
    assert mcp_server.framework_search("prompt injection")["matches"][0]["id"] == "LLM01:2025"


def test_sca_live_or_labelled_cache():
    out = mcp_server.run_sca_scan("vulnus/requirements.txt")
    assert out["source"] in ("pip-audit (live)", "CACHED fixture (pip-audit unavailable)")
    assert any("requests 2.25.0" in f["title"] for f in out["findings"])


def test_lookup_filters_by_severity():
    mcp_server.run_sast_scan("vulnus")
    out = mcp_server.lookup_findings(severity="critical")
    assert out["count"] == 1 and out["findings"][0]["band"] == "Critical"


# --- Mock router ---
@pytest.mark.parametrize("text,tool_name", [
    ("scan the vulnus code", "run_sast_scan"),
    ("check vulnus dependencies", "run_sca_scan"),
    ("which controls relate to prompt injection", "framework_search"),
    ("show high findings", "lookup_findings"),
])
def test_router_picks_tool(text, tool_name):
    assert agent.route(text, agent._target([agent.HumanMessage(text)]))[0] == tool_name


def test_router_asks_when_target_missing():
    assert isinstance(agent.route("scan the code", None), str)


# --- Memory ---
@tool
def run_sast_scan(path: str) -> str:
    """Fake code scan."""
    return json.dumps({"path": path, "findings": []})


def test_memory_persists_across_graph_instances():
    async def go():
        await agent.run_turn("I want to assess vulnus", "t1", tools=[run_sast_scan], mock=True)
        return await agent.run_turn("scan the code", "t1", tools=[run_sast_scan], mock=True)
    out = asyncio.run(go())
    assert out["steps"][0]["args"] == {"path": "vulnus"}


def test_new_thread_has_no_memory():
    async def go():
        await agent.run_turn("I want to assess vulnus", "t1", tools=[run_sast_scan], mock=True)
        return await agent.run_turn("scan the code", "t2", tools=[run_sast_scan], mock=True)
    out = asyncio.run(go())
    assert out["steps"] == [] and "Which folder" in out["reply"]
