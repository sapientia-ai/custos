"""LLM settings (provider, base URL, model, API key) and the chat model built from them. Key precedence: UI session > OS keyring > .env."""
import os
import time
from urllib.parse import urlparse

import config

PROVIDERS = {"ollama": "Ollama (local)", "openai": "OpenAI", "compatible": "OpenAI-compatible", "mock": "Mock (rule-based)"}
DEFAULT_URL = {"ollama": config.OLLAMA_BASE_URL, "openai": "https://api.openai.com/v1", "compatible": os.getenv("LLM_BASE_URL", "")}
DEFAULT_MODEL = {"ollama": config.OLLAMA_MODEL, "openai": config.OPENAI_MODEL, "compatible": os.getenv("LLM_MODEL", "")}
KEY_ENV = {"openai": "OPENAI_API_KEY", "compatible": "LLM_API_KEY"}
KEYRING = "custos"
LOCAL = {"127.0.0.1", "localhost", "::1"}


# --- Validation ---
def check_url(url: str) -> str:
    u = urlparse(url or "")
    if u.hostname and (u.scheme == "https" or (u.scheme == "http" and u.hostname in LOCAL)):
        return url.rstrip("/")
    raise ValueError("base URL must use https (http is allowed only for localhost)")


def is_remote(s: dict) -> bool:
    return s["provider"] in ("openai", "compatible") and urlparse(s["base_url"]).hostname not in LOCAL


# --- Keys ---
def _keyring():
    try:
        import keyring
        return keyring
    except ImportError:
        return None


def keyring_available() -> bool:
    return _keyring() is not None


def stored_key(provider: str) -> str:
    """Key saved in the OS keyring, else the .env / environment value."""
    kr, key = _keyring(), None
    if kr and provider in KEY_ENV:
        try:
            key = kr.get_password(KEYRING, provider)
        except Exception:
            key = None
    env = os.getenv(KEY_ENV.get(provider, ""), "")
    return key or ("" if env == "ollama" else env)


def remember_key(provider: str, key: str) -> None:
    _keyring().set_password(KEYRING, provider, key)


def forget_key(provider: str) -> None:
    kr = _keyring()
    if kr:
        try:
            kr.delete_password(KEYRING, provider)
        except Exception:
            pass


def mask(key: str) -> str:
    return f"set (ends …{key[-4:]})" if key else "not set"


# --- Settings ---
def resolve(provider: str | None = None, saved: dict | None = None, session_key: str | None = None) -> dict:
    """Full settings for a provider: saved non-secret values over defaults, key from session > keyring > .env."""
    provider = provider or config.PROVIDER
    saved = saved or {}
    key = "ollama" if provider == "ollama" else (session_key or stored_key(provider) if provider in KEY_ENV else "")
    return {"provider": provider, "base_url": saved.get("base_url") or DEFAULT_URL.get(provider, ""),
            "model": saved.get("model") or DEFAULT_MODEL.get(provider, ""), "temperature": saved.get("temperature"), "api_key": key}


def problem(s: dict) -> str | None:
    """Why these settings cannot be used, or None."""
    if s["provider"] == "mock":
        return None
    if s["provider"] not in PROVIDERS:
        return f"unknown provider {s['provider']}"
    if not s["model"]:
        return "choose a model"
    try:
        check_url(s["base_url"])
    except ValueError as e:
        return str(e)
    if s["provider"] in KEY_ENV and not s["api_key"]:
        return "enter an API key in the Settings tab"
    return None


def label(s: dict) -> str:
    return "Mock (rule-based router)" if s["provider"] == "mock" else f"{PROVIDERS[s['provider']]} · {s['model']}"


def public(s: dict) -> dict:
    """Settings without the key, safe to store, log or trace."""
    return {k: v for k, v in s.items() if k != "api_key"}


# --- Environment hand-off to the tool server (inherited at spawn: not on the command line, not on disk) ---
def to_env(s: dict) -> dict:
    env = {"LLM_PROVIDER": s["provider"], "LLM_BASE_URL": s["base_url"], "LLM_MODEL": s["model"],
           "LLM_TEMPERATURE": "" if s["temperature"] is None else str(s["temperature"]), "CUSTOS_MOCK": "1" if s["provider"] == "mock" else "0"}
    return {**env, "LLM_API_KEY": s["api_key"]} if s["api_key"] else env


def from_env() -> dict:
    p = os.getenv("LLM_PROVIDER") or config.PROVIDER
    s = resolve(p, {"base_url": os.getenv("LLM_BASE_URL"), "model": os.getenv("LLM_MODEL")})
    if os.getenv("LLM_API_KEY"):
        s["api_key"] = os.environ["LLM_API_KEY"]
    t = os.getenv("LLM_TEMPERATURE")
    s["temperature"] = float(t) if t else None
    return s


# --- Model ---
def chat_model(s: dict, quick: bool = False, **kw):
    """OpenAI-API chat model for any provider. quick: short advisory call (tight timeout, capped tokens, no reasoning pass on Ollama)."""
    from langchain_openai import ChatOpenAI
    reason = "mock mode has no chat model" if s["provider"] == "mock" else problem(s)
    if reason:
        raise ValueError(reason)
    opts = {"timeout": 180 if s["provider"] == "ollama" else 60, "max_retries": 1}
    if s["temperature"] is not None:
        opts["temperature"] = s["temperature"]
    if quick:
        opts.update(timeout=30, max_retries=0, max_tokens=200)
        if s["provider"] == "ollama":
            opts["reasoning_effort"] = "none"
    return ChatOpenAI(model=s["model"], base_url=s["base_url"], api_key=s["api_key"] or "none", **{**opts, **kw})


def ollama_models(base_url: str) -> list[str]:
    import httpx
    try:
        root = check_url(base_url).removesuffix("/v1")
        return sorted(m["name"] for m in httpx.get(f"{root}/api/tags", timeout=3).json().get("models", []))
    except Exception:
        return []


def test_connection(s: dict, model=None) -> dict:
    """One tiny call, then one with a trivial tool bound, to show the model answers and can call tools."""
    from langchain_core.tools import tool

    @tool
    def ping(text: str) -> str:
        """Echo the text."""
        return text

    start = time.time()
    try:
        m = model or chat_model(s, quick=True)
        m.invoke("Reply with OK.")
        out = m.bind_tools([ping]).invoke("Call the ping tool with text 'hi'.")
        return {"ok": True, "tools": bool(getattr(out, "tool_calls", None)), "secs": round(time.time() - start, 1)}
    except Exception as e:
        return {"ok": False, "error": config.scrub(str(e)).replace(s.get("api_key") or "\0", "<key>")[:300], "secs": round(time.time() - start, 1)}
