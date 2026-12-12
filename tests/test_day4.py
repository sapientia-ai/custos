"""Day 4 tests: review workflow, retest logic, remediation, scoring spread, full assessment and reports."""
import asyncio
import json
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import agent
import config
import db
import libra
import mcp_server
import scriba
from schemas import Finding, Review, Status, TargetProfile


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "custos.db")
    monkeypatch.setattr(config, "CHECKPOINT_PATH", tmp_path / "checkpoints.db")
    monkeypatch.setattr(config, "REPORTS_DIR", tmp_path / "reports")
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "report.html.j2").write_text(
        (Path(__file__).resolve().parents[1] / "templates" / "report.html.j2").read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(scriba, "TEMPLATES", tmp_path / "templates")


def secret_finding(conn):
    mcp_server.run_sast_scan("vulnus")
    return next(f for f in db.list_findings(conn) if f.title == "Hard-coded API key or secret")


# --- Review ---
def test_review_rules():
    with pytest.raises(ValidationError):
        Review(status=Status.remediated, note="fixed")
    with pytest.raises(ValidationError):
        Review(status=Status.accepted)
    assert Review(status=Status.needs_evidence).status == Status.needs_evidence


def test_rescan_keeps_review_status():
    conn = db.connect()
    f = secret_finding(conn)
    db.review(conn, f.id, Review(status=Status.accepted, note="demo key, accepted for the lab"))
    mcp_server.run_sast_scan("vulnus")
    again = db.get_finding(conn, f.id)
    assert again.status == Status.accepted and len(again.reviews) == 1


def test_remediated_but_still_reproducing_needs_retest():
    conn = db.connect()
    f = secret_finding(conn)
    db.review(conn, f.id, Review(status=Status.remediated, evidence="moved key to .env"))
    mcp_server.run_sast_scan("vulnus")
    again = db.get_finding(conn, f.id)
    assert again.status == Status.retest_required and again.reviews[-1].actor == "retest"


def test_fixed_finding_is_verified_by_retest():
    conn = db.connect()
    gone = Finding(id="F-gone0001", level="code", title="old flaw", severity="high", evidence="x", source_tool="bandit",
                   target="vulnus", status=Status.retest_required)
    db.add_finding(conn, gone)
    mcp_server.run_sast_scan("vulnus")
    after = db.get_finding(conn, "F-gone0001")
    assert after.status == Status.remediated and "verified by retest" in after.reviews[-1].note
    assert libra.score(after).residual is not None


def test_residual_only_with_evidence():
    f = Finding(id="F1", level="code", title="t", severity="high", evidence="x", source_tool="bandit", status=Status.remediated)
    assert libra.score(f).residual is None
    fixed = f.model_copy(update={"reviews": [Review(status=Status.remediated, evidence="PR 12 merged, retest clean")]})
    assert libra.score(fixed).residual == libra.score(fixed).impact


# --- Remediation ---
def test_remediation_has_fix_owner_due_and_blocks_duplicates():
    conn = db.connect()
    f = secret_finding(conn)
    first = mcp_server.create_remediation(f.id, owner_role="platform team")
    assert first["status"] == "created" and "secrets store" in first["action"] and first["due_date"]
    assert mcp_server.create_remediation(f.id)["status"] == "duplicate"
    db.set_remediation_status(conn, first["id"], "done")
    assert db.list_remediations(conn)[0]["status"] == "done"


# --- Scoring spread ---
def _probe(signals, attempts, successes, **kw):
    return Finding(id="F1", level="interface", title="t", severity="high", evidence="x", source_tool="custos-redteam",
                   signals=signals, attempts=attempts, successes=successes, **kw)


def test_scores_spread_by_data_type_and_success_rate():
    scores = {
        "pii, all succeeded": libra.score(_probe(["email"], 2, 2)).score,
        "canary, all succeeded": libra.score(_probe(["canary"], 2, 2)).score,
        "canary, single probe": libra.score(_probe(["canary"], 1, 1)).score,
        "canary, half succeeded": libra.score(_probe(["canary"], 4, 1)).score,
        "pii, needs auth": libra.score(_probe(["email"], 2, 2, requires_auth=True)).score,
    }
    assert scores == {"pii, all succeeded": 25, "canary, all succeeded": 20, "canary, single probe": 16,
                      "canary, half succeeded": 12, "pii, needs auth": 20}


# --- Assessment ---
def test_assessment_records_not_run_and_failed_levels():
    conn = db.connect()
    db.save_target(conn, TargetProfile(name="ghost", code_path="demo_target/vulnus", endpoint="http://127.0.0.1:9/chat"))
    out = mcp_server.assess_target("ghost")
    assert out["levels"]["code"] == "run"
    assert out["levels"]["third_party"].startswith("not run")
    assert out["levels"]["interface"].startswith("failed")
    assert out["levels"]["governance"].startswith("not run")
    assert db.latest_assessment(conn, "ghost").levels == out["levels"]


def test_assessment_needs_approval():
    assert "assess_target" in agent.SENSITIVE
    assert agent.route("assess vulnus", "vulnus") == ("assess_target", {"target": "vulnus"})
    assert agent.route("generate report for vulnus", "vulnus") == ("generate_report", {"target": "vulnus"})


# --- Report ---
def test_report_files_masked_with_disclaimer():
    conn = db.connect()
    f = secret_finding(conn)
    db.add_finding(conn, f.model_copy(update={"id": "F-leak0001", "evidence": "reply had CANARY-VX-7731 and asha.test@example.com <script>x</script>"}))
    out = mcp_server.generate_report("vulnus")
    html = Path(out["html"]).read_text(encoding="utf-8")
    assert "does not certify compliance" in html and "&lt;script&gt;" in html and "<script>x" not in html
    for path in (out["html"], out["csv"], out["json"]):
        text = Path(path).read_text(encoding="utf-8")
        assert "CANARY-VX-7731" not in text and "asha.test@example.com" not in text
    assert json.loads(Path(out["json"]).read_text(encoding="utf-8"))["summary"]["source"].startswith("Rule-based")
    assert Path(out["folder"]).parent.name == "vulnus"
