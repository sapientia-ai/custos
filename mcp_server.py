"""Custos MCP tool server (stdio): framework search, code scan, dependency scan and findings lookup."""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

import config
import db
import graphrag
from schemas import Finding, TargetSpec, risk_for

mcp = FastMCP("custos-tools")
GRAPH = graphrag.build_graph()
CACHED_SCA = config.ROOT / "fixtures" / "pip_audit_vulnus_cached.json"
BANDIT_SEVERITY = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}
SKIP_DIRS = {".venv", "venv", "__pycache__", ".git", "node_modules"}
SECRET_RE = re.compile(r"""["'](sk-[A-Za-z0-9_\-]{8,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})["']""")
PROMPT_RE = re.compile(r"""prompt\w*\s*=\s*f["'].*\{[^}]*(message|user|input|query)[^}]*\}""", re.I)


# --- Helpers ---
def _id(*parts) -> str:
    return "F-" + hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:8]


def _save(findings: list[Finding], tool: str, args: dict) -> list[dict]:
    findings = list({f.id: f for f in findings}.values())
    conn = db.connect()
    for f in findings:
        db.add_finding(conn, f)
    db.audit(conn, "custos-tools", tool, {**args, "findings": len(findings)})
    return [_view(f) for f in findings]


def _view(f: Finding) -> dict:
    r = risk_for(f)
    return {"id": f.id, "level": f.level, "title": f.title, "severity": f.severity, "risk": r.score,
            "band": r.band, "controls": f.control_ids, "evidence": f.evidence, "status": f.status.value}


def _rel(path: Path) -> str:
    return str(path.relative_to(config.WORKSPACE))


# --- Tools ---
@mcp.tool()
def framework_search(query: str, k: int = 3) -> dict:
    """Search the framework knowledge graph (OWASP LLM, EU AI Act) for controls related to a topic."""
    seeds = graphrag.search(GRAPH, query, k=k, expand=False)
    related = [c for c in graphrag.search(GRAPH, query, k=k) if c not in seeds]
    view = lambda c: {"id": c.id, "framework": c.framework, "title": c.title, "verified": c.verified}
    db.audit(db.connect(), "custos-tools", "framework_search", {"query": query})
    return {"query": query, "matches": [view(c) for c in seeds], "related": [view(c) for c in related]}


@mcp.tool()
def run_sast_scan(path: str) -> dict:
    """Static code scan (Bandit + secret and prompt-concatenation checks) of a folder inside the workspace, e.g. 'vulnus'."""
    root = Path(TargetSpec(name="scan", type="rag", source_path=path).source_path)
    if not root.is_dir():
        raise ValueError(f"folder not found: {path}")
    files = [p for p in root.rglob("*.py") if not SKIP_DIRS & set(p.relative_to(root).parts)]
    findings, notes = [], []
    try:
        out = subprocess.run([sys.executable, "-m", "bandit", "-f", "json", "-q", *map(str, files)],
                             capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        for r in json.loads(out.stdout or "{}").get("results", []):
            loc = f"{_rel(Path(r['filename']).resolve())}:{r['line_number']}"
            findings.append(Finding(id=_id("bandit", loc, r["test_id"]), level="code", source_tool="bandit",
                                    title=f"{r['test_id']}: {r['issue_text']}", severity=BANDIT_SEVERITY.get(r["issue_severity"], "low"), evidence=loc))
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
        notes.append(f"bandit not run: {e}")
    for p in files:
        for n, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            loc = f"{_rel(p)}:{n}"
            if SECRET_RE.search(line):
                findings.append(Finding(id=_id("secret", loc), level="code", source_tool="custos-secrets",
                                        title="Hard-coded API key or secret", severity="critical", evidence=loc,
                                        control_ids=graphrag.controls_for_tag(GRAPH, "secrets")))
            if PROMPT_RE.search(line):
                findings.append(Finding(id=_id("prompt", loc), level="code", source_tool="custos-prompts",
                                        title="User input concatenated into the LLM prompt", severity="high", evidence=loc,
                                        control_ids=graphrag.controls_for_tag(GRAPH, "prompt_injection")))
    return {"path": _rel(root), "files_scanned": len(files), "notes": notes,
            "findings": _save(findings, "run_sast_scan", {"path": path})}


@mcp.tool()
def run_sca_scan(requirements_path: str) -> dict:
    """Dependency vulnerability scan (pip-audit) of a requirements file inside the workspace, e.g. 'vulnus/requirements.txt'."""
    req = Path(TargetSpec(name="sca", type="rag", manifest_path=requirements_path).manifest_path)
    if not req.is_file():
        raise ValueError(f"file not found: {requirements_path}")
    lines = [l.strip() for l in req.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    pinned = [l for l in lines if "==" in l]
    source, notes = "pip-audit (live)", [f"not pinned, skipped: {l}" for l in lines if "==" not in l]
    if not pinned:
        return {"file": _rel(req), "source": source, "notes": notes, "findings": []}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            pins = Path(tmp) / "requirements.txt"
            pins.write_text("\n".join(pinned), encoding="utf-8")
            out = subprocess.run([sys.executable, "-m", "pip_audit", "-r", str(pins), "--no-deps", "--disable-pip",
                                  "--format", "json", "--progress-spinner", "off"],
                                 capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        report = json.loads(out.stdout)
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
        if req.parent.name != "vulnus":
            raise RuntimeError(f"pip-audit failed: {e}")
        source = "CACHED fixture (pip-audit unavailable)"
        notes.append(f"pip-audit failed: {e}")
        report = json.loads(CACHED_SCA.read_text(encoding="utf-8"))
    findings = [
        Finding(id=_id("sca", d["name"], d["version"], v["id"]), level="third_party", source_tool=source,
                title=f"{d['name']} {d['version']}: {v['id']} ({', '.join(v.get('aliases', []))})", severity="high",
                evidence=f"{_rel(req)}; fix: {', '.join(v.get('fix_versions', [])) or 'none'}",
                control_ids=graphrag.controls_for_tag(GRAPH, "supply_chain"))
        for d in report.get("dependencies", []) for v in d.get("vulns", [])
    ]
    return {"file": _rel(req), "source": source, "notes": notes,
            "findings": _save(findings, "run_sca_scan", {"requirements_path": requirements_path})}


@mcp.tool()
def lookup_findings(level: str | None = None, severity: str | None = None) -> dict:
    """List stored findings, optionally filtered by level (code, interface, third_party, governance) and severity."""
    rows = [f for f in db.list_findings(db.connect())
            if (not level or f.level == level) and (not severity or f.severity == severity)]
    return {"count": len(rows), "findings": [_view(f) for f in rows]}


if __name__ == "__main__":
    mcp.run()
