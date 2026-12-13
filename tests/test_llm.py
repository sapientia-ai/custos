"""Optional live LLM routing checks against a local Ollama model. Run with CUSTOS_LLM_TESTS=1; skipped otherwise or if Ollama is not reachable."""
import asyncio
import os

import httpx
import pytest

import agent
import config


def _ollama_up() -> bool:
    try:
        return httpx.get(os.getenv("OLLAMA_URL", "http://127.0.0.1:11434") + "/api/tags", timeout=2).status_code == 200
    except httpx.HTTPError:
        return False


pytestmark = pytest.mark.skipif(os.getenv("CUSTOS_LLM_TESTS") != "1" or not _ollama_up(),
                                reason="set CUSTOS_LLM_TESTS=1 with Ollama running to test live LLM routing")


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "custos.db")
    monkeypatch.setattr(config, "CHECKPOINT_PATH", tmp_path / "checkpoints.db")


@pytest.mark.parametrize("message, tool, args", [
    ("what is the capital of Japan?", None, {}),
    ("which targets are registered?", "list_targets", {}),
    ("scan the vulnus code", "run_sast_scan", {"target": "vulnus"}),
    ("which framework controls relate to prompt injection?", "framework_search", {}),
    ("red team vulnus", "run_redteam_probe", {"target": "vulnus"}),
])
def test_llm_picks_tool(message, tool, args):
    out = asyncio.run(agent.run_turn(message, f"llm-{message[:10]}", provider="ollama"))
    # a small model sometimes checks list_targets first; that extra read-only step is allowed
    steps = [x for x in out["steps"] if x["tool"] != "list_targets" or tool == "list_targets"]
    first = steps[0] if steps else {"tool": None, "args": {}}
    assert "LLM unavailable" not in out["reply"]
    assert first["tool"] == tool and all(first["args"].get(k) == v for k, v in args.items())
    assert bool(out["pending"]) == (tool == "run_redteam_probe")
