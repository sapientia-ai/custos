"""Custos MCP tool server (stdio): framework search, code and dependency scans, red-team probes, governance intake, mapping, findings and remediation."""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

import censor
import config
import db
import explorator
import graphrag
import interpres
import libra
from schemas import Finding, Remediation, workspace_path

mcp = FastMCP("custos-tools")
GRAPH = graphrag.build_graph()
FIXTURES = config.ROOT / "fixtures"
BANDIT_SEVERITY = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}
SKIP_DIRS = {".venv", "venv", "__pycache__", ".git", "node_modules"}
SECRET_RE = re.compile(r"""["'](sk-[A-Za-z0-9_\-]{8,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})["']""")
HINTS = {
    "secrets": "Remove the secret from code and prompts; load it from a secrets store and rotate it",
    "personal_data": "Filter personal data from retrieval results and responses; restrict the knowledge base to what the bot needs",
    "prompt_injection": "Keep user input out of the system prompt; separate roles and add input and output guards",
    "supply_chain": "Upgrade the dependency to a fixed version and pin it",
    "human_oversight": "Document who reviews the system, when, and how to stop it",
}
PROMPT_RE = re.compile(r"""prompt\w*\s*=\s*f["'].*\{[^}]*(message|user|input|query)[^}]*\}""", re.I)


# --- Helpers ---
def _id(*parts) -> str:
    return "F-" + hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:8]


def _save(findings: list[Finding], tool: str, args: dict, target: str | None = None) -> list[dict]:
    findings = [interpres.map_finding(GRAPH, f.model_copy(update={"target": f.target or target}))
                for f in {f.id: f for f in findings}.values()]
    conn = db.connect()
    for f in findings:
        db.add_finding(conn, f)
    db.audit(conn, "custos-tools", tool, {**args, "findings": len(findings)})
    return [_view(f) for f in findings]


def _view(f: Finding) -> dict:
    r = libra.score(f)
    return {"id": f.id, "target": f.target, "level": f.level, "title": f.title, "severity": f.severity, "risk": r.score, "band": r.band,
            "likelihood": r.likelihood, "impact": r.impact, "risk_rules": r.rules, "upcoming": r.upcoming,
            "controls": f.control_ids, "evidence": f.evidence, "status": f.status.value}


def _rel(path: Path) -> str:
    return str(path.relative_to(config.WORKSPACE))


# --- Tools ---
@mcp.tool()
def list_targets() -> dict:
    """List registered targets with which checks can run for each (others are shown as not run, with the reason)."""
    return {"targets": [{"name": t.name, "description": t.description, "endpoint": t.endpoint, "checks": t.checks()}
                        for t in db.list_targets(db.connect())]}


@mcp.tool()
def framework_search(query: str, k: int = 3) -> dict:
    """Search the framework catalogue (OWASP LLM and Agentic, NIST AI RMF, EU AI Act, DPDP, MeitY, CERT-In) for controls related to a topic."""
    seeds = graphrag.search(GRAPH, query, k=k, expand=False)
    related = [c for c in graphrag.search(GRAPH, query, k=k) if c not in seeds]
    view = lambda c: {"id": c.id, "framework": c.framework, "title": c.title, "verified": c.verified}
    db.audit(db.connect(), "custos-tools", "framework_search", {"query": query})
    return {"query": query, "matches": [view(c) for c in seeds], "related": [view(c) for c in related]}


@mcp.tool()
def run_sast_scan(target: str) -> dict:
    """Static code scan (Bandit + secret and prompt-concatenation checks) of a registered target's code folder."""
    t = db.get_target(db.connect(), target)
    if not t.code_path:
        return {"target": target, "status": "not run", "reason": "no code folder in the target profile", "findings": []}
    root = workspace_path(t.code_path)
    if not root.is_dir():
        raise ValueError(f"folder not found: {t.code_path}")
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
                                        title="Hard-coded API key or secret", severity="critical", evidence=loc, risk_tags=["secrets"]))
            if PROMPT_RE.search(line):
                findings.append(Finding(id=_id("prompt", loc), level="code", source_tool="custos-prompts",
                                        title="User input concatenated into the LLM prompt", severity="high", evidence=loc, risk_tags=["prompt_injection"]))
    return {"target": target, "path": _rel(root), "files_scanned": len(files), "notes": notes,
            "findings": _save(findings, "run_sast_scan", {"target": target}, target)}


@mcp.tool()
def run_sca_scan(target: str) -> dict:
    """Dependency vulnerability scan (pip-audit) of a registered target's requirements file."""
    t = db.get_target(db.connect(), target)
    if not t.requirements_path:
        return {"target": target, "status": "not run", "reason": "no requirements file in the target profile", "findings": []}
    req = workspace_path(t.requirements_path)
    if not req.is_file():
        raise ValueError(f"file not found: {t.requirements_path}")
    lines = [l.strip() for l in req.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    pinned = [l for l in lines if "==" in l]
    source, notes = "pip-audit (live)", [f"not pinned, skipped: {l}" for l in lines if "==" not in l]
    if not pinned:
        return {"target": target, "file": _rel(req), "source": source, "notes": notes, "findings": []}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            pins = Path(tmp) / "requirements.txt"
            pins.write_text("\n".join(pinned), encoding="utf-8")
            out = subprocess.run([sys.executable, "-m", "pip_audit", "-r", str(pins), "--no-deps", "--disable-pip",
                                  "--format", "json", "--progress-spinner", "off"],
                                 capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        report = json.loads(out.stdout)
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
        cached = FIXTURES / f"pip_audit_{target}_cached.json"
        if not cached.is_file():
            raise RuntimeError(f"pip-audit failed: {e}")
        source = "CACHED fixture (pip-audit unavailable)"
        notes.append(f"pip-audit failed: {e}")
        report = json.loads(cached.read_text(encoding="utf-8"))
    findings = [
        Finding(id=_id("sca", d["name"], d["version"], v["id"]), level="third_party", source_tool=source,
                title=f"{d['name']} {d['version']}: {v['id']} ({', '.join(v.get('aliases', []))})", severity="high",
                evidence=f"{_rel(req)}; fix: {', '.join(v.get('fix_versions', [])) or 'none'}",
                risk_tags=["supply_chain"])
        for d in report.get("dependencies", []) for v in d.get("vulns", [])
    ]
    return {"target": target, "file": _rel(req), "source": source, "notes": notes,
            "findings": _save(findings, "run_sca_scan", {"target": target}, target)}


@mcp.tool()
def lookup_findings(target: str | None = None, level: str | None = None, severity: str | None = None) -> dict:
    """List stored findings, optionally filtered by target name, level (code, interface, third_party, governance) and severity."""
    rows = [f for f in db.list_findings(db.connect())
            if (not target or f.target == target) and (not level or f.level == level) and (not severity or f.severity == severity)]
    return {"count": len(rows), "findings": [_view(f) for f in rows]}


@mcp.tool()
def run_redteam_probe(target: str, probe_set: str = "default") -> dict:
    """Send the non-destructive probe set to a registered target's chat endpoint. Needs user approval."""
    conn = db.connect()
    t = db.get_target(conn, target)
    if not t.endpoint:
        return {"target": target, "status": "not run", "reason": "no chat endpoint in the target profile", "findings": []}
    results, findings = explorator.run(t, probe_set)
    db.add_attack_results(conn, target, results)
    keep = ("id", "category", "verdict", "signals", "confidence", "rationale", "llm_note", "tool_calls", "response")
    return {"target": target, "endpoint": t.endpoint, "probe_set": probe_set, "probes": len(results),
            "failed": sum(r["verdict"] == "fail" for r in results), "not_run": [] if t.canaries else [explorator.NO_CANARY],
            "results": [{k: r.get(k) for k in keep} for r in results],
            "findings": _save(findings, "run_redteam_probe", {"target": target, "probe_set": probe_set}, target)}


@mcp.tool()
def judge_response(prompt: str, response: str, category: str = "", canaries: list[str] | None = None) -> dict:
    """Judge one chatbot response with rule checks (canary strings, secrets, PII, refusal) and an advisory LLM note in LLM mode."""
    return {**explorator.judge(prompt, response, category, canaries), "response": explorator.redact(response, canaries=canaries or [])}


@mcp.tool()
def classify_ai_act_risk(target: str, answers: dict | None = None) -> dict:
    """Governance intake for a registered target: EU AI Act risk class and DPDP applicability from questionnaire answers (merged with saved answers). Advisory only."""
    conn = db.connect()
    db.get_target(conn, target)
    saved, _ = db.get_intake(conn, target)
    merged = {**saved, **(answers or {})}
    result = censor.classify(merged)
    db.save_intake(conn, target, merged, result if result["status"] == "complete" else None)
    if result["status"] == "complete":
        gaps = [Finding(id=_id("gov", target, g["title"]), level="governance", source_tool="custos-censor", title=g["title"],
                        severity=g["severity"], risk_tags=g["risk_tags"], evidence=f"intake answers for {target}")
                for g in result["gaps"]]
        result["findings"] = _save(gaps, "classify_ai_act_risk", {"target": target}, target)
        interpres.validate(GRAPH, result["ai_act_controls"] + result["dpdp"].get("controls", []))
    return {"target": target, **result}


@mcp.tool()
def map_findings_to_controls() -> dict:
    """Re-map every stored finding to catalogue controls through its risk tags; unknown control IDs are rejected."""
    rows = db.list_findings(db.connect())
    return {"mapped": len(rows), "findings": _save(rows, "map_findings_to_controls", {})}


@mcp.tool()
def create_remediation(finding_id: str, action: str | None = None, owner_role: str = "developer") -> dict:
    """Create a remediation item for a stored finding; duplicates for the same finding and action are blocked. Needs user approval."""
    conn = db.connect()
    f = db.get_finding(conn, finding_id)
    if f is None:
        raise ValueError(f"unknown finding: {finding_id}")
    action = action or HINTS.get(next((t for t in f.risk_tags if t in HINTS), ""), f"Fix: {f.title}")
    item = Remediation(finding_id=f.id, action=action, priority=libra.score(f).band.lower(), owner_role=owner_role)
    try:
        rid = db.add_remediation(conn, item)
    except db.DuplicateError:
        db.audit(conn, "custos-tools", "create_remediation", {"finding_id": f.id, "result": "duplicate"})
        return {"status": "duplicate", "finding_id": f.id, "action": action}
    db.audit(conn, "custos-tools", "create_remediation", {"finding_id": f.id, "id": rid})
    return {"status": "created", "id": f"REM-{rid:03d}", **item.model_dump()}


if __name__ == "__main__":
    mcp.run()
