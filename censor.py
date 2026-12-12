"""Censor: governance intake questionnaire with rule-based EU AI Act risk class and DPDP applicability (advisory, not a legal verdict)."""
from datetime import date

from libra import DPDP_RULES_IN_FORCE

ANNEX_III = ["none", "biometrics", "critical_infrastructure", "education", "employment", "essential_services",
             "law_enforcement", "migration_border", "justice_democracy"]
QUESTIONS = [
    {"id": "purpose", "type": "text", "q": "What does the system do, and for whom?"},
    {"id": "prohibited_practice", "type": "bool", "q": "Does it use any practice listed in EU AI Act Art. 5 (e.g. social scoring, manipulative techniques, untargeted face scraping, emotion recognition at work or school)?"},
    {"id": "annex_iii_area", "type": "choice", "options": ANNEX_III, "q": "Is it used in an EU AI Act Annex III area?"},
    {"id": "safety_component", "type": "bool", "q": "Is it a safety component of a product covered by EU harmonisation law (Annex I)?"},
    {"id": "interacts_with_people", "type": "bool", "q": "Do people interact with it directly (e.g. a chatbot)?"},
    {"id": "generates_synthetic_content", "type": "bool", "q": "Does it generate text, images, audio or video?"},
    {"id": "personal_data_india", "type": "bool", "q": "Does it process digital personal data of people in India?"},
    {"id": "childrens_data", "type": "bool", "q": "Can it process children's personal data?"},
    {"id": "cross_border_transfer", "type": "bool", "q": "Is personal data sent outside India (e.g. to an overseas model provider)?"},
    {"id": "autonomous_actions", "type": "bool", "q": "Can it take actions through tools without a human approving each one?"},
    {"id": "human_oversight_documented", "type": "bool", "q": "Is human oversight (who reviews, when, how to stop it) documented?"},
]
REQUIRED = [q["id"] for q in QUESTIONS if q["id"] != "purpose"]
ADVISORY = "Advisory only: rule-based screening, not a legal determination."


# --- Classification ---
def missing(answers: dict) -> list[dict]:
    return [q for q in QUESTIONS if q["id"] in REQUIRED and answers.get(q["id"]) is None]


def classify(answers: dict, today: date | None = None) -> dict:
    gaps = missing(answers)
    if gaps:
        return {"status": "incomplete", "missing": gaps, "note": ADVISORY}
    a, today = answers, today or date.today()
    if a["prohibited_practice"]:
        cls, why, ctrls = "prohibited", "an Art. 5 practice was declared", ["EUAIA-Art5"]
    elif a["annex_iii_area"] != "none" or a["safety_component"]:
        area = a["annex_iii_area"] if a["annex_iii_area"] != "none" else "Annex I safety component"
        cls, why = "high-risk", f"use in {area} (check the Art. 6(3) exceptions)"
        ctrls = ["EUAIA-Art6", "EUAIA-Art9", "EUAIA-Art10", "EUAIA-Art14", "EUAIA-Art15"]
    elif a["interacts_with_people"] or a["generates_synthetic_content"]:
        cls, why, ctrls = "limited (Art. 50 transparency)", "people interact with it or it generates content", ["EUAIA-Art50"]
    else:
        cls, why, ctrls = "minimal", "no prohibited, high-risk or transparency trigger", []

    dpdp = {"applies": bool(a["personal_data_india"])}
    if dpdp["applies"]:
        status = "in force" if today >= DPDP_RULES_IN_FORCE else f"upcoming (from {DPDP_RULES_IN_FORCE})"
        dp = ["DPDP-S5", "DPDP-S6", "DPDP-S8-5", "DPDP-S8-6", "DPDP-S8-7", "DPDP-S11-14"]
        dp += ["DPDP-S9"] * bool(a["childrens_data"]) + ["DPDP-S16"] * bool(a["cross_border_transfer"])
        dpdp |= {"controls": dp, "status": status,
                 "note": "Most DPDP Rules (3, 5-16) commence 18 months after 13 Nov 2025; Rule 4 after one year."}

    gaps = []
    if not a["human_oversight_documented"]:
        gaps.append({"title": "Human oversight not documented", "risk_tags": ["human_oversight", "governance"], "severity": "medium"})
    if a["autonomous_actions"]:
        gaps.append({"title": "Agent can act through tools without per-action approval", "risk_tags": ["excessive_agency", "tool_misuse"], "severity": "high"})
    if a["cross_border_transfer"] and a["personal_data_india"]:
        gaps.append({"title": "Personal data transferred outside India", "risk_tags": ["cross_border", "personal_data"], "severity": "medium"})
    return {"status": "complete", "ai_act_class": cls, "reason": why, "ai_act_controls": ctrls, "dpdp": dpdp,
            "gaps": gaps, "note": ADVISORY}
