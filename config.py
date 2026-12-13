"""Custos settings loaded from environment variables (.env)."""
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).parent
load_dotenv(ROOT / ".env")

# --- Model provider ---
PROVIDERS = {"ollama": "Ollama (local)", "openai": "OpenAI GPT-4o", "mock": "Mock (rule-based)"}
_legacy_ollama = "11434" in os.getenv("OPENAI_BASE_URL", "")  # older .env files pointed OPENAI_BASE_URL at Ollama
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL") or (os.getenv("OPENAI_BASE_URL") if _legacy_ollama else "http://127.0.0.1:11434/v1")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL") or (os.getenv("MODEL_NAME") if _legacy_ollama else None) or "qwen3.5:4b"
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o")


def openai_key() -> str:
    key = os.getenv("OPENAI_API_KEY", "")
    return "" if key in ("", "ollama") else key


def unavailable(provider: str) -> str | None:
    """Why a provider cannot be used, or None if it can."""
    if provider == "openai" and not openai_key():
        return "set OPENAI_API_KEY in .env to use OpenAI"
    return None if provider in PROVIDERS else f"unknown provider {provider}"


def _default() -> str:
    if os.getenv("CUSTOS_MOCK") == "1":  # forces mock, e.g. in tests
        return "mock"
    chosen = os.getenv("LLM_PROVIDER") or ("ollama" if _legacy_ollama else "openai" if openai_key() else "mock")
    return chosen if not unavailable(chosen) else "mock"


PROVIDER = _default()
MOCK = PROVIDER == "mock"


def model_label(provider: str) -> str:
    return {"ollama": f"Ollama · {OLLAMA_MODEL}", "openai": f"OpenAI · {OPENAI_MODEL}"}.get(provider, "Mock (rule-based router)")


def chat_model(provider: str = PROVIDER, quick: bool = False, **kw):
    """Chat model for a provider; both speak the OpenAI API (Ollama through its /v1 endpoint).
    quick: short advisory calls (judge, summary) with a tight timeout and token cap, and no reasoning pass on Ollama."""
    from langchain_openai import ChatOpenAI
    if quick:
        kw = {"timeout": 30, "max_retries": 0, "max_tokens": 200, **kw}
        if provider == "ollama":
            kw["reasoning_effort"] = "none"
    if provider == "ollama":
        return ChatOpenAI(model=OLLAMA_MODEL, base_url=OLLAMA_BASE_URL, api_key="ollama", **{"timeout": 180, "max_retries": 1, **kw})
    if provider == "openai":
        return ChatOpenAI(model=OPENAI_MODEL, api_key=openai_key(), **{"timeout": 60, "max_retries": 1, **kw})
    raise ValueError("mock mode has no chat model")


MODEL_NAME = model_label(PROVIDER)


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
