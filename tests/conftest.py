"""Shared test setup: mock mode, and record every approval, review and UI action in tests as the "test-run" actor, never as the user."""
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["CUSTOS_MOCK"] = "1"  # unit tests never call a real LLM; tests/test_llm.py opts in per call

import config


@pytest.fixture(autouse=True)
def test_actor(monkeypatch):
    monkeypatch.setattr(config, "ACTOR", "test-run")
