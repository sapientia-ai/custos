"""Libra: deterministic 5x5 risk scoring (likelihood x impact) with the rules that fired recorded for each finding."""
from datetime import date

from schemas import Finding, RiskScore

BASE = {"low": (2, 2), "medium": (3, 3), "high": (3, 4), "critical": (4, 5)}
DPDP_RULES_IN_FORCE = date(2027, 5, 13)  # DPDP Rules 2025 r.1(4): Rules 3 and 5-16 commence 18 months after 13 Nov 2025


# --- Scoring ---
def score(f: Finding, today: date | None = None) -> RiskScore:
    l, i = BASE[f.severity]
    rules = [f"base from {f.severity} severity: L{l} x I{i}"]
    tags = set(f.risk_tags)

    def raise_to(kind, value, why):
        nonlocal l, i
        if kind == "L" and value > l:
            l = value
            rules.append(f"L{value}: {why}")
        if kind == "I" and value > i:
            i = value
            rules.append(f"I{value}: {why}")

    if f.level == "interface" and f.source_tool.startswith("custos-redteam"):
        raise_to("L", 5, "exploit demonstrated against the live endpoint")
    if f.level == "code" and "prompt_injection" in tags:
        raise_to("L", 4, "user input reaches the prompt")
    if "personal_data" in tags:
        raise_to("I", 5, "personal data exposed")
    if "secrets" in tags:
        raise_to("I", 5, "secret or credential exposed")
    if tags & {"sensitive_disclosure", "excessive_agency", "tool_misuse", "code_execution"}:
        raise_to("I", 4, "confidential data or agent actions at stake")
    if f.status.value == "needs-evidence" and l > 1:
        l -= 1
        rules.append(f"L{l}: evidence still needed")

    today = today or date.today()
    upcoming = [f"{m.control_id} (from {DPDP_RULES_IN_FORCE})" for m in f.mappings
                if m.framework == "DPDP" and today < DPDP_RULES_IN_FORCE]
    if upcoming:
        rules.append("DPDP obligations flagged as upcoming; they do not change the current score")
    return RiskScore(finding_id=f.id, likelihood=l, impact=i, rules=rules, upcoming=upcoming)
