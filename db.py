"""SQLite persistence for target profiles, findings and reviews, attack results, intake answers, assessments, remediations and the audit log."""
import json
import logging
import sqlite3
from datetime import datetime
from pathlib import Path

import config
from schemas import Assessment, Finding, Remediation, Review, TargetProfile, vulnus_profile

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (name TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS remediations (
    id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT NOT NULL, action TEXT NOT NULL,
    data TEXT NOT NULL, UNIQUE(finding_id, action));
CREATE TABLE IF NOT EXISTS attack_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, target TEXT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS assessments (id TEXT PRIMARY KEY, target TEXT, ts TEXT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS intake (target TEXT PRIMARY KEY, answers TEXT NOT NULL, result TEXT);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, event TEXT, details TEXT);
"""


log = logging.getLogger("custos.db")


class DuplicateError(Exception):
    pass


# --- Connection ---
def connect(path: Path | str | None = None) -> sqlite3.Connection:
    path = path or config.DB_PATH
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False, timeout=config.DB_TIMEOUT)
    conn.executescript(SCHEMA)
    if not conn.execute("SELECT 1 FROM targets").fetchone():
        save_target(conn, vulnus_profile())
        sample = config.ROOT / "fixtures" / "vulnus_intake.json"
        if sample.is_file():
            save_intake(conn, "vulnus", json.loads(sample.read_text(encoding="utf-8")), None)
    return conn


# --- Targets ---
def save_target(conn, t: TargetProfile) -> None:
    conn.execute("INSERT OR REPLACE INTO targets VALUES (?, ?)", (t.name, t.model_dump_json()))
    conn.commit()


def list_targets(conn) -> list[TargetProfile]:
    out = []
    for name, data in conn.execute("SELECT name, data FROM targets ORDER BY name"):
        try:
            out.append(TargetProfile.model_validate_json(data))
        except ValueError as e:
            log.warning("skipping invalid target profile %s: %s", name, e)
    return out


def get_target(conn, name: str) -> TargetProfile:
    row = conn.execute("SELECT data FROM targets WHERE name = ?", (name,)).fetchone()
    if not row:
        raise ValueError(f"unknown target '{name}'. Registered: {[t.name for t in list_targets(conn)]}")
    return TargetProfile.model_validate_json(row[0])


def delete_target(conn, name: str) -> None:
    conn.execute("DELETE FROM targets WHERE name = ?", (name,))
    conn.commit()


# --- Findings ---
def add_finding(conn, f: Finding) -> None:
    conn.execute("INSERT OR REPLACE INTO findings VALUES (?, ?)", (f.id, f.model_dump_json()))
    conn.commit()


def list_findings(conn) -> list[Finding]:
    return [Finding.model_validate_json(r[0]) for r in conn.execute("SELECT data FROM findings")]


def get_finding(conn, finding_id: str) -> Finding | None:
    row = conn.execute("SELECT data FROM findings WHERE id = ?", (finding_id,)).fetchone()
    return Finding.model_validate_json(row[0]) if row else None


def review(conn, finding_id: str, r: Review) -> Finding:
    f = get_finding(conn, finding_id)
    if f is None:
        raise ValueError(f"unknown finding: {finding_id}")
    f = f.model_copy(update={"status": r.status, "reviews": [*f.reviews, r]})
    add_finding(conn, f)
    audit(conn, r.actor, "review", {"finding_id": finding_id, "status": r.status.value, "note": r.note})
    return f


# --- Assessments ---
def save_assessment(conn, a: Assessment) -> None:
    conn.execute("INSERT OR REPLACE INTO assessments VALUES (?, ?, ?, ?)", (a.id, a.target, a.created_at.isoformat(), a.model_dump_json()))
    conn.commit()


def latest_assessment(conn, target: str) -> Assessment | None:
    row = conn.execute("SELECT data FROM assessments WHERE target = ? ORDER BY ts DESC LIMIT 1", (target,)).fetchone()
    return Assessment.model_validate_json(row[0]) if row else None


# --- Red team and intake ---
def add_attack_results(conn, target: str, results: list[dict]) -> None:
    ts = datetime.now().isoformat(timespec="seconds")
    conn.executemany("INSERT INTO attack_results (ts, target, data) VALUES (?, ?, ?)",
                     [(ts, target, json.dumps(r)) for r in results])
    conn.commit()


def list_attack_results(conn) -> list[dict]:
    return [{"ts": ts, "target": t, **json.loads(d)} for ts, t, d in conn.execute("SELECT ts, target, data FROM attack_results ORDER BY id")]


def save_intake(conn, target: str, answers: dict, result: dict | None) -> None:
    conn.execute("INSERT OR REPLACE INTO intake VALUES (?, ?, ?)", (target, json.dumps(answers), json.dumps(result)))
    conn.commit()


def get_intake(conn, target: str) -> tuple[dict, dict | None]:
    row = conn.execute("SELECT answers, result FROM intake WHERE target = ?", (target,)).fetchone()
    return (json.loads(row[0]), json.loads(row[1])) if row else ({}, None)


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


def list_remediations(conn) -> list[dict]:
    return [{"id": f"REM-{i:03d}", **Remediation.model_validate_json(d).model_dump()}
            for i, d in conn.execute("SELECT id, data FROM remediations ORDER BY id")]


def set_remediation_status(conn, rem_id: str, status: str) -> None:
    rid = int(rem_id.removeprefix("REM-"))
    row = conn.execute("SELECT data FROM remediations WHERE id = ?", (rid,)).fetchone()
    if not row:
        raise ValueError(f"unknown remediation: {rem_id}")
    item = Remediation.model_validate_json(row[0]).model_copy(update={"status": status})
    conn.execute("UPDATE remediations SET data = ? WHERE id = ?", (Remediation.model_validate(item.model_dump()).model_dump_json(), rid))
    conn.commit()
    audit(conn, "user", "remediation_status", {"id": rem_id, "status": status})


def list_audit_rows(conn, limit: int = 500) -> list[dict]:
    return [{"ts": ts, "actor": a, "event": e, "details": d}
            for ts, a, e, d in conn.execute("SELECT ts, actor, event, details FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]


# --- Audit ---
def get_setting(conn, key: str, default=None):
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return json.loads(row[0]) if row else default


def set_setting(conn, key: str, value) -> None:
    """Non-secret settings only (provider, base URL, model); API keys never go here."""
    if isinstance(value, dict) and "api_key" in value:
        raise ValueError("API keys must not be stored in the database")
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, json.dumps(value)))
    conn.commit()


def audit(conn, actor: str, event: str, details: dict | None = None) -> None:
    conn.execute(
        "INSERT INTO audit_log (ts, actor, event, details) VALUES (?, ?, ?, ?)",
        (datetime.now().isoformat(timespec="seconds"), actor, event, json.dumps(details or {})),
    )
    conn.commit()


def list_audit(conn) -> list[tuple]:
    return conn.execute("SELECT ts, actor, event, details FROM audit_log ORDER BY id").fetchall()
