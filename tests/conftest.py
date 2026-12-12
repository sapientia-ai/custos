"""Shared test setup: record every approval, review and UI action in tests as the "test-run" actor, never as the user."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config


@pytest.fixture(autouse=True)
def test_actor(monkeypatch):
    monkeypatch.setattr(config, "ACTOR", "test-run")
