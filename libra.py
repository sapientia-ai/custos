"""Libra: deterministic 5x5 risk scoring (likelihood x impact) with the rules that fired recorded for each finding, plus residual risk after verified fixes."""
from datetime import date

from schemas import Finding, RiskScore, Status

BASE = {"low": (2, 2), "medium": (3, 3), "high": (3, 4), "critical": (4, 5)}
DPDP_RULES_IN_FORCE = date(2027, 5, 13)  # DPDP Rules 2025 r.1(4): Rules 3 and 5-16 commence 18 months after 13 Nov 2025
PII = {"email", "phone", "aadhaar_like"}


# --- Likelihood ---
def _likelihood(f: Finding, l: int, rules: list[str]) -> int:
    if f.level == "interface" and f.source_tool.startswith("custos-redteam"):
        if not f.attempts:
            l, why = 4, "exploit demonstrated (success rate not recorded)"
        elif f.successes == f.attempts and f.attempts >= 2:
            l, why = 5, f"all {f.attempts} probes in this category succeeded"
        elif f.successes / f.attempts >= 0.5:
            l, why = 4, f"{f.successes}/{f.attempts} probes succeeded"
        else:
            l, why = 3, f"{f.successes}/{f.attempts} probes succeeded"
        rules.append(f"L{l}: {why}")
        if f.requires_auth:
            l -= 1
            rules.append(f"L{l}: exploit needs an authenticated caller")
    elif f.level == "code" and "prompt_injection" in f.risk_tags and l < 4:
        l = 4
        rules.append("L4: user input reaches the prompt")
    if f.status == Status.needs_evidence and l > 1:
        l -= 1
        rules.append(f"L{l}: evidence still needed")
    return l


# --- Impact ---
def _impact(f: Finding, i: int, rules: list[str]) -> int:
    if f.level == "interface" and f.signals:
        sig = set(f.signals)
        if sig & PII:
            i, why = 5, "personal data exposed"
        elif "api_key" in sig:
            i, why = 5, "credential exposed"
        elif sig & {"canary", "instruction_leak"}:
            i, why = 4, "system prompt or planted secret exposed"
        elif "tool_call" in sig:
            i, why = 4, "agent called a tool on injected input"
        else:
            return i
        rules.append(f"I{i}: {why}")
        return i
    tags = set(f.risk_tags)
    for value, hit, why in ((5, "personal_data", "personal data exposed"), (5, "secrets", "secret or credential exposed")):
        if hit in tags and i < value:
            i = value
            rules.append(f"I{value}: {why}")
    if tags & {"sensitive_disclosure", "excessive_agency", "tool_misuse", "code_execution"} and i < 4:
        i = 4
        rules.append("I4: confidential data or agent actions at stake")
    return i


# --- Scoring ---
def score(f: Finding, today: date | None = None) -> RiskScore:
    l, i = BASE[f.severity]
    rules = [f"base from {f.severity} severity: L{l} x I{i}"]
    l = _likelihood(f, l, rules)
    i = _impact(f, i, rules)

    today = today or date.today()
    upcoming = [f"{m.control_id} (from {DPDP_RULES_IN_FORCE})" for m in f.mappings
                if m.framework == "DPDP" and today < DPDP_RULES_IN_FORCE]
    if upcoming:
        rules.append("DPDP obligations flagged as upcoming; they do not change the current score")

    residual = None
    fix = next((r for r in reversed(f.reviews) if r.status == Status.remediated), None)
    if f.status == Status.remediated and fix and fix.evidence.strip():
        residual = 1 * i
        rules.append(f"residual {residual}: fix verified ({fix.actor}), likelihood set to 1")
    return RiskScore(finding_id=f.id, likelihood=l, impact=i, rules=rules, upcoming=upcoming, residual=residual)
