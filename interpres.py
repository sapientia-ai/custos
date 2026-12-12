"""Interpres: map findings to catalogue controls by shared risk tags (ties broken by BM25 relevance to the title); unknown IDs are rejected."""
import networkx as nx

import graphrag
from schemas import ControlMapping, Finding

PER_FRAMEWORK = 2
ALIASES = {"secret_file": "secrets"}  # tags that map like another tag without sharing its scoring rules


# --- Validation ---
def validate(g: nx.Graph, control_ids: list[str]) -> list[str]:
    unknown = [c for c in control_ids if c not in g or g.nodes[c]["kind"] != "control"]
    if unknown:
        raise ValueError(f"control IDs not in the catalogue: {unknown}")
    return control_ids


# --- Mapping ---
def map_finding(g: nx.Graph, f: Finding) -> Finding:
    shared: dict[str, list[str]] = {}
    for tag in f.risk_tags:
        for cid in graphrag.controls_for_tag(g, ALIASES.get(tag, tag)):
            shared.setdefault(cid, []).append(tag)
    rel = graphrag.relevance(g, f.title)
    best: dict[str, list[tuple[str, list[str]]]] = {}
    for cid, tags in sorted(shared.items(), key=lambda kv: (-len(kv[1]), -rel[kv[0]], kv[0])):
        fw = g.nodes[cid]["control"].framework
        if len(best.setdefault(fw, [])) < PER_FRAMEWORK:
            best[fw].append((cid, tags))
    mappings = [ControlMapping(control_id=cid, framework=fw, rationale=f"shares risk tag(s): {', '.join(tags)}")
                for fw, rows in sorted(best.items()) for cid, tags in rows]
    ids = validate(g, [m.control_id for m in mappings])
    return f.model_copy(update={"mappings": mappings, "control_ids": ids})
