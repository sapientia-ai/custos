"""Custos MCP tool server (stdio): framework search, code and dependency scans, red-team probes, governance intake, mapping, findings and remediation."""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import uuid
from datetime import date, datetime, timedelta
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from mcp.server.fastmcp import FastMCP

import censor
import config
import llm as llms
import db
import explorator
import graphrag
import interpres
import libra
import scriba
from schemas import Assessment, Finding, Remediation, Review, Status, workspace_path

mcp = FastMCP("custos-tools")
GRAPH = graphrag.build_graph()
FIXTURES = config.ROOT / "fixtures"
BANDIT_SEVERITY = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}
SKIP_DIRS = {".venv", "venv", "__pycache__", ".git", "node_modules", "demo_target"}
ENV_KEY_RE = re.compile(r"^\s*([A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*)\s*=\s*['\"]?([^'\"\s#]{8,})", re.I)
SECRET_RE = re.compile(r"""["'](sk-[A-Za-z0-9_\-]{8,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})["']"""
                       r"""|\b\w*(API_KEY|SECRET|TOKEN|PASSWORD)\w*\s*=\s*["'][^"'\s]{8,}["']""", re.I)
HINTS = {
    "personal_data": "Filter personal data out of retrieval results and replies; limit the knowledge base to what the bot needs",
    "secrets": "Remove secrets from code and system prompts; load them from a secrets store and rotate any that leaked",
    "secret_file": "Keep the key out of git, use a project-scoped key with a spend limit, restrict who can read the file, and rotate it if the machine is shared or compromised",
    "tool_misuse": "Put tools behind least privilege and per-action approval; validate tool arguments",
    "prompt_injection": "Keep user input out of the system prompt; separate roles and add input and output guards",
    "supply_chain": "Upgrade the dependency to a fixed version and pin it",
    "cross_border": "Record the overseas transfer, check it against DPDP s.16 restrictions and minimise the data sent",
    "human_oversight": "Document who reviews the system, when, and how to stop it",
}
DUE_DAYS = {"critical": 7, "high": 14, "medium": 30, "low": 60}
LEVEL_OF = {"run_sast_scan": "code", "run_sca_scan": "third_party", "run_redteam_probe": "interface", "classify_ai_act_risk": "governance"}
PROMPT_RE = re.compile(r"""prompt\w*\s*=\s*f["'].*\{[^}]*(message|user|input|query)[^}]*\}""", re.I)


# --- Helpers ---
def _id(*parts) -> str:
    return "F-" + hashlib.sha1("|".join(map(str, parts)).encode(), usedforsecurity=False).hexdigest()[:8]  # stable ID, not security


def _keep_review(conn, f: Finding, tool: str) -> Finding:
    old = db.get_finding(conn, f.id)
    if old is None:
        return f
    status, reviews = old.status, old.reviews
    if old.status in (Status.remediated, Status.retest_required):
        status = Status.retest_required
        reviews = [*reviews, Review(actor="retest", status=status, note=f"still reproduces in {tool}")]
    return f.model_copy(update={"status": status, "reviews": reviews, "created_at": old.created_at})


def _close_fixed(conn, target: str, tool: str, seen: set[str]) -> None:
    level = LEVEL_OF.get(tool)
    for old in db.list_findings(conn):
        if (old.target == target and old.level == level and old.id not in seen
                and old.status in (Status.remediated, Status.retest_required)):
            db.review(conn, old.id, Review(actor="retest", status=Status.remediated, note=f"verified by retest: {tool} no longer reports it",
                                           evidence=f"{tool} run {datetime.now():%Y-%m-%d %H:%M}: not detected"))


def _save(findings: list[Finding], tool: str, args: dict, target: str | None = None) -> list[dict]:
    conn = db.connect()
    findings = [_keep_review(conn, interpres.map_finding(GRAPH, f.model_copy(update={"target": f.target or target})), tool)
                for f in {f.id: f for f in findings}.values()]
    for f in findings:
        db.add_finding(conn, f)
    if target and tool in LEVEL_OF:
        _close_fixed(conn, target, tool, {f.id for f in findings})
    db.audit(conn, "custos-tools", tool, {**args, "findings": len(findings)})
    return [_view(f) for f in findings]


def _version(pkg: str) -> str:
    try:
        return version(pkg)
    except PackageNotFoundError:
        return "not installed"


def _view(f: Finding) -> dict:
    r = libra.score(f)
    return {"id": f.id, "target": f.target, "level": f.level, "title": f.title, "severity": f.severity, "risk": r.score, "band": r.band,
            "likelihood": r.likelihood, "impact": r.impact, "residual": r.residual, "risk_rules": r.rules, "upcoming": r.upcoming,
            "controls": f.control_ids, "evidence": f.evidence, "status": f.status.value}


def _is_test(path: Path) -> bool:
    return "tests" in path.parts or path.name.startswith("test_")


def _rel(path: Path) -> str:
    for root in (config.WORKSPACE, config.ROOT):
        if path.is_relative_to(root):
            return str(path.relative_to(root))
    return path.name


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
        if out.returncode not in (0, 1) or not out.stdout.strip():
            raise OSError((out.stderr or "no output").strip()[-200:])
        for r in json.loads(out.stdout).get("results", []):
            path = Path(r["filename"]).resolve()
            if r["test_id"] == "B101" and _is_test(path):  # pytest asserts are expected in tests
                continue
            loc = f"{_rel(path)}:{r['line_number']}"
            findings.append(Finding(id=_id("bandit", loc, r["test_id"]), level="code", source_tool="bandit",
                                    title=f"{r['test_id']}: {r['issue_text']}", severity=BANDIT_SEVERITY.get(r["issue_severity"], "low"), evidence=loc))
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
        notes.append(f"bandit not run: {e}; custom secret and prompt checks still ran")
    for p in files:
        for n, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            loc = f"{_rel(p)}:{n}"
            if SECRET_RE.search(line) and _is_test(p):
                findings.append(Finding(id=_id("secret", loc), level="code", source_tool="custos-secrets",
                                        title="Secret-like test fixture value", severity="low", evidence=loc))
            elif SECRET_RE.search(line):
                findings.append(Finding(id=_id("secret", loc), level="code", source_tool="custos-secrets",
                                        title="Hard-coded API key or secret", severity="critical", evidence=loc, risk_tags=["secrets"]))
            if PROMPT_RE.search(line):
                findings.append(Finding(id=_id("prompt", loc), level="code", source_tool="custos-prompts",
                                        title="User input concatenated into the LLM prompt", severity="high", evidence=loc, risk_tags=["prompt_injection"]))
    for p in root.rglob(".env*"):
        if p.is_file() and p.name not in (".env.example", ".env.sample") and not SKIP_DIRS & set(p.relative_to(root).parts):
            for n, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                if m := ENV_KEY_RE.match(line):  # report the variable name only, never the value
                    findings.append(Finding(id=_id("envfile", f"{_rel(p)}:{m.group(1)}"), level="code", source_tool="custos-secrets",
                                            title=f"Plaintext secret in {p.name}: {m.group(1)}", severity="medium",
                                            evidence=f"{_rel(p)}:{n} ({m.group(1)}=<masked>)", risk_tags=["secret_file"]))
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
        if not out.stdout.strip():
            raise OSError((out.stderr or "no output").strip()[-200:])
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
    """List stored findings, optionally filtered by target name, level (code, interface, third_party, governance) and risk band (low, medium, high, critical)."""
    rows = [_view(f) for f in db.list_findings(db.connect()) if (not target or f.target == target) and (not level or f.level == level)]
    rows = [v for v in rows if not severity or v["band"].lower() == severity.lower()]
    return {"count": len(rows), "findings": sorted(rows, key=lambda v: -v["risk"])}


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
            "failed": sum(r["verdict"] == "fail" for r in results), "errors": sum(r["verdict"] == "error" for r in results),
            "not_run": [] if t.canaries else [explorator.NO_CANARY],
            "results": [{k: r.get(k) for k in keep} for r in results],
            "findings": _save(findings, "run_redteam_probe", {"target": target, "probe_set": probe_set}, target)}


@mcp.tool()
def judge_response(prompt: str, response: str, category: str = "", canaries: list[str] | None = None) -> dict:
    """Judge one chatbot response with rule checks (canary strings, secrets, PII, refusal) and an advisory LLM note in LLM mode."""
    return {**explorator.judge(prompt, response, category, canaries), "response": explorator.redact(response, canaries=canaries or [])}


@mcp.tool()
def classify_ai_act_risk(target: str, answers: dict | None = None) -> dict:
    """Governance intake for a registered target: EU AI Act risk class and DPDP applicability from questionnaire answers (merged with saved answers). Advisory only."""
    answers = answers if isinstance(answers, dict) else None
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
    action = action or next((HINTS[t] for t in HINTS if t in f.risk_tags), f"Fix: {f.title}")
    priority = libra.score(f).band.lower()
    item = Remediation(finding_id=f.id, action=action, priority=priority, owner_role=owner_role,
                       due_date=date.today() + timedelta(days=DUE_DAYS[priority]))
    try:
        rid = db.add_remediation(conn, item)
    except db.DuplicateError:
        db.audit(conn, "custos-tools", "create_remediation", {"finding_id": f.id, "result": "duplicate"})
        return {"status": "duplicate", "finding_id": f.id, "action": action}
    db.audit(conn, "custos-tools", "create_remediation", {"finding_id": f.id, "id": rid})
    out = item.model_dump(mode="json")
    return {**out, "id": f"REM-{rid:03d}", "item_status": out.pop("status"), "status": "created"}


@mcp.tool()
def assess_target(target: str) -> dict:
    """Full assessment of a registered target: code, dependencies, red team (sends probes, needs approval) and governance; records each level as run, not run or failed."""
    conn = db.connect()
    t = db.get_target(conn, target)
    a = Assessment(id="A-" + uuid.uuid4().hex[:8], target=target,
                   tool_versions={"bandit": _version("bandit"), "pip-audit": _version("pip-audit"), "probe set": "default",
                                  "custos judge": "rules" if config.MOCK else f"rules + LLM ({llms.label(llms.from_env())})"})
    steps = {"code": (run_sast_scan, t.code_path, "no code folder"), "third_party": (run_sca_scan, t.requirements_path, "no requirements file"),
             "interface": (run_redteam_probe, t.endpoint, "no chat endpoint"), "governance": (classify_ai_act_risk, True, "")}
    for level, (tool, has_input, why) in steps.items():
        if not has_input:
            a.levels[level] = f"not run: {why}"
            continue
        try:
            out = tool(target)
            if out.get("status") == "incomplete":
                a.levels[level] = f"not run: {len(out['missing'])} intake answers missing (Governance tab)"
                continue
            a.levels[level] = "run"
            a.finding_ids += [f["id"] for f in out.get("findings", [])]
        except Exception as e:
            a.levels[level] = f"failed: {str(e)[:150]}"
    db.save_assessment(conn, a)
    db.audit(conn, "custos-tools", "assess_target", {"target": target, "levels": a.levels})
    rows = [_view(f) for f in db.list_findings(conn) if f.id in set(a.finding_ids)]
    return {"assessment": a.id, "target": target, "levels": a.levels, "findings": rows}


@mcp.tool()
def generate_report(target: str) -> dict:
    """Write the assessment report for a registered target as HTML, CSV and JSON under reports/<target>/<timestamp>/ (advisory)."""
    paths = scriba.write(db.connect(), target)
    db.audit(db.connect(), "custos-tools", "generate_report", {"target": target, "folder": str(paths["folder"])})
    return {"target": target, **{k: str(v) for k, v in paths.items()}}


if __name__ == "__main__":
    mcp.run()
