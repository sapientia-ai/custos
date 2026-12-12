"""Custos settings loaded from environment variables (.env)."""
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).parent
load_dotenv(ROOT / ".env")

# --- Settings ---
MOCK = os.getenv("CUSTOS_MOCK", "1") == "1" or not os.getenv("OPENAI_API_KEY")
MODEL_NAME = os.getenv("MODEL_NAME", "gpt-4o-mini")
TRACING = os.getenv("LANGSMITH_TRACING", "false").lower() == "true" and bool(os.getenv("LANGSMITH_API_KEY"))
os.environ["LANGSMITH_TRACING"] = "true" if TRACING else "false"
VULNUS_URL = os.getenv("VULNUS_URL", "http://127.0.0.1:8001")
ALLOWED_HOSTS = [h.strip() for h in os.getenv("ALLOWED_HOSTS", "127.0.0.1,localhost").split(",") if h.strip()]
DB_PATH = ROOT / os.getenv("CUSTOS_DB", "data/custos.db")
CHECKPOINT_PATH = ROOT / os.getenv("CUSTOS_CHECKPOINTS", "data/checkpoints.db")
WORKSPACE = (ROOT / os.getenv("CUSTOS_WORKSPACE", "..")).resolve()
PACKS_DIR = ROOT / "packs"
DB_TIMEOUT = float(os.getenv("CUSTOS_DB_TIMEOUT", "5"))
REPORTS_DIR = ROOT / os.getenv("CUSTOS_REPORTS", "reports")
ACTOR = os.getenv("CUSTOS_ACTOR", "user")  # who approvals, reviews and UI actions are recorded as; tests and smoke runs use "test-run"
