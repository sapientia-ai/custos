"""SQLite persistence for findings, remediations and the audit log."""
import json
import sqlite3
from datetime import datetime
from pathlib import Path

import config
from schemas import Finding, Remediation

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS remediations (
    id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT NOT NULL, action TEXT NOT NULL,
    data TEXT NOT NULL, UNIQUE(finding_id, action));
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, event TEXT, details TEXT);
"""


class DuplicateError(Exception):
    pass


# --- Connection ---
def connect(path: Path | str | None = None) -> sqlite3.Connection:
    path = path or config.DB_PATH
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.executescript(SCHEMA)
    return conn


# --- Findings ---
def add_finding(conn, f: Finding) -> None:
    conn.execute("INSERT OR REPLACE INTO findings VALUES (?, ?)", (f.id, f.model_dump_json()))
    conn.commit()


def list_findings(conn) -> list[Finding]:
    return [Finding.model_validate_json(r[0]) for r in conn.execute("SELECT data FROM findings")]


# --- Remediations ---
def add_remediation(conn, r: Remediation) -> int:
    try:
        cur = conn.execute(
            "INSERT INTO remediations (finding_id, action, data) VALUES (?, ?, ?)",
            (r.finding_id, r.action.strip().lower(), r.model_dump_json()),
        )
    except sqlite3.IntegrityError:
        raise DuplicateError(f"remediation already exists for {r.finding_id}")
    conn.commit()
    return cur.lastrowid


def list_remediations(conn) -> list[Remediation]:
    return [Remediation.model_validate_json(r[0]) for r in conn.execute("SELECT data FROM remediations")]


# --- Audit ---
def audit(conn, actor: str, event: str, details: dict | None = None) -> None:
    conn.execute(
        "INSERT INTO audit_log (ts, actor, event, details) VALUES (?, ?, ?, ?)",
        (datetime.now().isoformat(timespec="seconds"), actor, event, json.dumps(details or {})),
    )
    conn.commit()


def list_audit(conn) -> list[tuple]:
    return conn.execute("SELECT ts, actor, event, details FROM audit_log ORDER BY id").fetchall()
