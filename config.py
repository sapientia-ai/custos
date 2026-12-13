"""Custos settings loaded from environment variables (.env)."""
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).parent
load_dotenv(ROOT / ".env")

# --- Model provider defaults (the Settings tab and llm.py build on these) ---
_legacy_ollama = "11434" in os.getenv("OPENAI_BASE_URL", "")  # older .env files pointed OPENAI_BASE_URL at Ollama
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL") or (os.getenv("OPENAI_BASE_URL") if _legacy_ollama else "http://127.0.0.1:11434/v1")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL") or (os.getenv("MODEL_NAME") if _legacy_ollama else None) or "qwen3.5:4b"
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o")


def _default() -> str:
    if os.getenv("CUSTOS_MOCK") == "1":  # forces mock, e.g. in tests
        return "mock"
    has_key = os.getenv("OPENAI_API_KEY", "") not in ("", "ollama")
    return os.getenv("LLM_PROVIDER") or ("ollama" if _legacy_ollama else "openai" if has_key else "mock")


PROVIDER = _default()
MOCK = PROVIDER == "mock"


def scrub(text: str) -> str:
    """Remove the values of any configured keys from text before it is logged or shown."""
    for name, value in os.environ.items():
        if value and len(value) >= 8 and any(w in name.upper() for w in ("KEY", "TOKEN", "SECRET", "PASSWORD")):
            text = text.replace(value, f"<{name}>")
    return text

# --- Settings ---
TRACING = os.getenv("LANGSMITH_TRACING", "false").lower() == "true" and bool(os.getenv("LANGSMITH_API_KEY"))
os.environ["LANGSMITH_TRACING"] = "true" if TRACING else "false"
VULNUS_URL = os.getenv("VULNUS_URL", "http://127.0.0.1:8001")
ALLOWED_HOSTS = [h.strip() for h in os.getenv("ALLOWED_HOSTS", "127.0.0.1,localhost").split(",") if h.strip()]
DB_PATH = ROOT / os.getenv("CUSTOS_DB", "data/custos.db")
CHECKPOINT_PATH = ROOT / os.getenv("CUSTOS_CHECKPOINTS", "data/checkpoints.db")
WORKSPACE = (ROOT / os.getenv("CUSTOS_WORKSPACE", "..")).resolve()
PACKS_DIR = ROOT / "packs"
DB_TIMEOUT = float(os.getenv("CUSTOS_DB_TIMEOUT", "5"))
LLM_JUDGE = os.getenv("CUSTOS_LLM_JUDGE", "auto")  # auto: only where the rules are inconclusive; on: every probe; off: never
TOOL_TIMEOUT = float(os.getenv("CUSTOS_TOOL_TIMEOUT", "600"))  # seconds before a tool call is reported as timed out
REPORTS_DIR = ROOT / os.getenv("CUSTOS_REPORTS", "reports")
ACTOR = os.getenv("CUSTOS_ACTOR", "user")  # who approvals, reviews and UI actions are recorded as; tests and smoke runs use "test-run"
