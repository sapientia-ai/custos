"""Scriba: builds the assessment report (HTML, CSV, JSON) from stored findings, reviews, mappings, remediation and the audit log, with secrets and PII masked."""
import json
import os
from collections import Counter
from datetime import datetime
from pathlib import Path

import pandas as pd
from jinja2 import Environment, FileSystemLoader, select_autoescape

import config
import db
import explorator
import libra

TEMPLATES = config.ROOT / "templates"
DISCLAIMER = ("Advisory only. This report is produced by automated, rule-based checks and does not certify compliance, "
              "security or conformity with any law or standard. Findings and classifications need review by a qualified person.")
LIMITATIONS = [
    "Red-team probes are a small, non-destructive set; passing them is not proof of safety.",
    "The judge is rule-based (canaries, secrets, PII patterns, refusals); an LLM opinion, when shown, is advisory.",
    "EU AI Act and DPDP results come from intake answers, not a legal review. Most DPDP Rules apply from 13 May 2027.",
    "Control mappings come from shared risk tags and need human confirmation.",
    "ISO/IEC 42001 is not covered: the standard is paid and was not available for verification.",
]


# --- Masking ---
def mask(text, canaries: list[str]) -> str:
    return explorator.redact(str(text), limit=2000, canaries=canaries)


# --- Summary ---
def summary(target: str, rows: list[dict], levels: dict) -> dict:
    bands = Counter(r["band"] for r in rows)
    top = sorted(rows, key=lambda r: -r["risk"])[:3]
    text = (f"{len(rows)} finding(s) for {target}: " + ", ".join(f"{bands[b]} {b}" for b in ("Critical", "High", "Medium", "Low") if bands[b])
            + ". Highest: " + "; ".join(f"{r['title']} ({r['risk']})" for r in top) + ". "
            + f"Not run or failed: {', '.join(f'{k} ({v})' for k, v in levels.items() if v not in ('run', 'ready')) or 'none'}.")
    if config.MOCK:
        return {"text": text, "source": "Rule-based summary (mock mode)"}
    try:
        from langchain_openai import ChatOpenAI
        llm = ChatOpenAI(model=config.MODEL_NAME, base_url=os.getenv("OPENAI_BASE_URL") or None, temperature=0)
        out = llm.invoke("Write a 4-sentence executive summary of this AI assurance result for a manager. Do not claim compliance. "
                         f"Facts: {text}").content.strip()
        return {"text": out, "source": "AI-generated summary (advisory); facts: " + text}
    except Exception as e:
        return {"text": text, "source": f"Rule-based summary (LLM unavailable: {e})"}


# --- Build ---
def build(conn, target: str) -> dict:
    t = db.get_target(conn, target)
    cans = t.canaries
    findings = [f for f in db.list_findings(conn) if f.target == target]
    a = db.latest_assessment(conn, target)
    levels = a.levels if a else {k: v for k, v in t.checks().items()}
    rows = []
    for f in sorted(findings, key=lambda f: -libra.score(f).score):
        r = libra.score(f)
        rows.append({"id": f.id, "level": f.level, "title": mask(f.title, cans), "severity": f.severity, "likelihood": r.likelihood,
                     "impact": r.impact, "risk": r.score, "band": r.band, "residual": r.residual, "status": f.status.value,
                     "evidence": mask(f.evidence, cans), "controls": ", ".join(f.control_ids), "rules": r.rules, "upcoming": r.upcoming,
                     "reviews": [{"ts": x.ts.strftime("%Y-%m-%d %H:%M"), "actor": x.actor, "status": x.status.value,
                                  "note": mask(x.note, cans), "evidence": mask(x.evidence, cans)} for x in f.reviews]})
    by_fw: dict[str, list[dict]] = {}
    for f in findings:
        for m in f.mappings:
            by_fw.setdefault(m.framework, []).append({"control": m.control_id, "finding": f.id, "rationale": m.rationale})
    ids = {f.id for f in findings}
    _, intake = db.get_intake(conn, target)
    audit = [{**r, "details": mask(r["details"], cans)} for r in db.list_audit_rows(conn, 2000)
             if target in r["details"] or any(i in r["details"] for i in ids)][:40]
    probes = [{k: (mask(v, cans) if isinstance(v, str) else v) for k, v in r.items() if k in ("ts", "id", "category", "verdict", "signals", "response")}
              for r in db.list_attack_results(conn) if r["target"] == target][-16:]
    return {"generated": datetime.now().strftime("%Y-%m-%d %H:%M"), "target": target, "disclaimer": DISCLAIMER,
            "profile": {"description": t.description, "endpoint": t.endpoint, "style": t.style, "code": t.code_path,
                        "requirements": t.requirements_path, "header names": list(t.headers), "canaries": len(cans), "tools": t.tools},
            "assessment": a.id if a else None, "levels": levels, "tool_versions": a.tool_versions if a else {},
            "summary": summary(target, rows, levels), "governance": intake, "findings": rows, "mappings": by_fw,
            "remediation": [r for r in db.list_remediations(conn) if r["finding_id"] in ids], "probes": probes,
            "audit": audit, "limitations": LIMITATIONS}


# --- Write ---
def write(conn, target: str) -> dict:
    data = build(conn, target)
    folder = config.REPORTS_DIR / target / datetime.now().strftime("%Y%m%d-%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]))
    html = env.get_template("report.html.j2").render(**data)
    (folder / "report.html").write_text(html, encoding="utf-8")
    cols = ["id", "level", "title", "severity", "likelihood", "impact", "risk", "band", "residual", "status", "controls", "evidence"]
    pd.DataFrame(data["findings"], columns=cols).to_csv(folder / "findings.csv", index=False)
    (folder / "report.json").write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    return {"folder": folder, "html": folder / "report.html", "csv": folder / "findings.csv", "json": folder / "report.json"}
