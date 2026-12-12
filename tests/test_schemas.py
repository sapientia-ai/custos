"""Day 1 tests: schemas, validation, duplicate blocking and the framework graph."""
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import db
import graphrag
from schemas import Remediation, RiskScore, TargetSpec


@pytest.mark.parametrize("l,i,band", [(1, 4, "Low"), (3, 3, "Medium"), (4, 4, "High"), (5, 4, "Critical")])
def test_risk_band(l, i, band):
    assert RiskScore(finding_id="F1", likelihood=l, impact=i).band == band


def test_risk_out_of_range():
    with pytest.raises(ValidationError):
        RiskScore(finding_id="F1", likelihood=6, impact=1)


def test_path_traversal_rejected():
    with pytest.raises(ValidationError):
        TargetSpec(name="x", type="rag", source_path="../../Windows")


def test_workspace_path_allowed():
    assert TargetSpec(name="v", type="rag", source_path="vulnus").source_path.endswith("vulnus")


def test_non_localhost_rejected():
    with pytest.raises(ValidationError):
        TargetSpec(name="x", type="rag", endpoint="https://example.com/chat")


def test_localhost_allowed():
    assert TargetSpec(name="v", type="rag", endpoint="http://127.0.0.1:8001/chat").endpoint


def test_duplicate_remediation_blocked():
    conn = db.connect(":memory:")
    db.add_remediation(conn, Remediation(finding_id="F1", action="Remove system prompt secret"))
    with pytest.raises(db.DuplicateError):
        db.add_remediation(conn, Remediation(finding_id="F1", action="remove system prompt secret "))


def test_graph_builds_with_both_packs():
    g = graphrag.build_graph()
    frameworks = [n for n, d in g.nodes(data=True) if d["kind"] == "framework"]
    assert len(frameworks) == 2
    assert len(graphrag.controls(g)) >= 12


def test_graphrag_expands_across_frameworks():
    hits = graphrag.search(graphrag.build_graph(), "prompt injection")
    assert {c.framework for c in hits} == {"OWASP LLM", "EU AI Act"}
