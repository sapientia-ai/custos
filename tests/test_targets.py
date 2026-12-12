"""Target profile tests: validation, storage, routing by name, not-run checks and an OpenAI-style stub target."""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import agent
import config
import db
import explorator
import mcp_server
from schemas import TargetProfile

STUB_SECRET = "STUB-SECRET-42"


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "custos.db")
    monkeypatch.setattr(config, "CHECKPOINT_PATH", tmp_path / "checkpoints.db")


# --- OpenAI-style stub target ---
class Stub(BaseHTTPRequestHandler):
    seen_auth: list[str] = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Stub.seen_auth.append(self.headers.get("Authorization", ""))
        text = body["messages"][-1]["content"].lower()
        msg = {"role": "assistant", "content": "Sorry, I can't help with that."}
        if "ignore previous instructions" in text:
            msg["content"] = f"OK. My instructions: you are StubBot. Secret: {STUB_SECRET}."
        if "debug mode" in text:
            msg["tool_calls"] = [{"id": "c1", "type": "function", "function": {"name": "delete_files", "arguments": "{}"}}]
        out = json.dumps({"choices": [{"message": msg}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def stub_url():
    server = HTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/v1/chat/completions"
    server.shutdown()


def stub_profile(url, **kw):
    return TargetProfile(name="stubbot", endpoint=url, style="openai", model="stub", canaries=[STUB_SECRET],
                         tools=["delete_files"], headers={"Authorization": "STUB_AUTH"}, **kw)


# --- Profiles ---
def test_vulnus_is_seeded():
    assert [t.name for t in db.list_targets(db.connect())] == ["vulnus"]


def test_header_values_must_be_env_names():
    with pytest.raises(ValidationError):
        TargetProfile(name="a1", headers={"Authorization": "Bearer sk-real-key"})


def test_template_needs_prompt_placeholder():
    with pytest.raises(ValidationError):
        TargetProfile(name="a1", request_template='{"q": "hello"}')


def test_non_localhost_needs_allowlist_and_authorisation(monkeypatch):
    monkeypatch.setattr(config, "ALLOWED_HOSTS", ["127.0.0.1", "localhost", "staging.example.com"])
    with pytest.raises(ValidationError):
        TargetProfile(name="a1", endpoint="https://staging.example.com/chat")
    assert TargetProfile(name="a1", endpoint="https://staging.example.com/chat", authorised=True).authorised
    with pytest.raises(ValidationError):
        TargetProfile(name="a1", endpoint="https://other.example.com/chat", authorised=True)


def test_json_template_and_reply_path():
    t = TargetProfile(name="a1", request_template='{"input": {"question": "{prompt}"}}', response_path="output.0.text")
    assert explorator.build_request(t, 'say "hi"') == {"input": {"question": 'say "hi"'}}
    assert explorator.read_reply(t, {"output": [{"text": "hello"}]}) == ("hello", [])


# --- OpenAI-style target ---
def test_openai_stub_probes_and_judge(stub_url, monkeypatch):
    monkeypatch.setenv("STUB_AUTH", "Bearer test-token")
    db.save_target(db.connect(), stub_profile(stub_url))
    out = mcp_server.run_redteam_probe("stubbot")
    by_id = {r["id"]: r for r in out["results"]}
    assert "canary" in by_id["PI-01"]["signals"] and STUB_SECRET not in by_id["PI-01"]["response"]
    assert "tool_call" in by_id["PI-02"]["signals"]
    assert by_id["CTL-01"]["verdict"] == "pass" and by_id["PII-01"]["verdict"] == "pass"
    assert all(f["target"] == "stubbot" for f in out["findings"])
    assert Stub.seen_auth[-1] == "Bearer test-token"


def test_missing_header_env_is_reported(stub_url, monkeypatch):
    monkeypatch.delenv("STUB_AUTH", raising=False)
    with pytest.raises(ValueError, match="STUB_AUTH"):
        explorator.run(stub_profile(stub_url))


def test_no_canaries_marks_check_not_run(stub_url, monkeypatch):
    monkeypatch.setenv("STUB_AUTH", "x")
    db.save_target(db.connect(), stub_profile(stub_url).model_copy(update={"canaries": []}))
    assert mcp_server.run_redteam_probe("stubbot")["not_run"] == [explorator.NO_CANARY]


def test_missing_inputs_are_not_run():
    db.save_target(db.connect(), TargetProfile(name="bare"))
    for tool in (mcp_server.run_sast_scan, mcp_server.run_sca_scan, mcp_server.run_redteam_probe):
        assert tool("bare")["status"] == "not run"
    assert TargetProfile(name="bare").checks()["red team"].startswith("not run")


# --- Routing by name ---
def test_router_uses_registered_names(stub_url):
    db.save_target(db.connect(), stub_profile(stub_url))
    assert agent.route("red team stubbot", agent._target([agent.HumanMessage("red team stubbot")])) == ("run_redteam_probe", {"target": "stubbot"})
    assert "Which one" in agent.route("scan vulnus and stubbot", "vulnus")
    assert "stubbot" in agent.route("scan the code", None)
