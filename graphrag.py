"""GraphRAG over framework packs: BM25 seed retrieval, then graph expansion via shared risk tags."""
import json
from pathlib import Path

import networkx as nx
from rank_bm25 import BM25Okapi

import config
from schemas import Control, Framework

# --- Load ---
def load_packs(folder: Path = config.PACKS_DIR) -> list[Framework]:
    return [Framework.model_validate(json.loads(p.read_text(encoding="utf-8"))) for p in sorted(folder.glob("*.json"))]


# --- Graph ---
def build_graph(packs: list[Framework] | None = None) -> nx.Graph:
    g = nx.Graph()
    for fw in packs or load_packs():
        g.add_node(fw.name, kind="framework")
        for c in fw.controls:
            g.add_node(c.id, kind="control", control=c)
            g.add_edge(fw.name, c.id)
            for tag in c.risk_tags:
                g.add_node(f"tag:{tag}", kind="risk_tag")
                g.add_edge(c.id, f"tag:{tag}")
    return g


def controls(g: nx.Graph) -> list[Control]:
    return [d["control"] for _, d in g.nodes(data=True) if d["kind"] == "control"]


def neighbors(g: nx.Graph, control_id: str) -> list[Control]:
    tags = [t for t in g.neighbors(control_id) if g.nodes[t]["kind"] == "risk_tag"]
    related = {c for t in tags for c in g.neighbors(t) if c != control_id}
    return [g.nodes[c]["control"] for c in sorted(related)]


def controls_for_tag(g: nx.Graph, tag: str) -> list[str]:
    node = f"tag:{tag}"
    return sorted(g.neighbors(node)) if node in g else []


# --- Retrieval ---
def relevance(g: nx.Graph, query: str) -> dict[str, float]:
    docs = controls(g)
    bm25 = BM25Okapi([f"{c.title} {c.summary} {' '.join(c.risk_tags)}".lower().replace("_", " ").split() for c in docs])
    return dict(zip((c.id for c in docs), bm25.get_scores(query.lower().split())))


def search(g: nx.Graph, query: str, k: int = 3, expand: bool = True) -> list[Control]:
    docs = controls(g)
    rel = relevance(g, query)
    scores = [rel[c.id] for c in docs]
    seeds = [docs[i] for i in sorted(range(len(docs)), key=lambda i: -scores[i])[:k] if scores[i] > 0]
    if not expand:
        return seeds
    seen, out = set(), []
    for c in seeds + [n for s in seeds for n in neighbors(g, s.id)]:
        if c.id not in seen:
            seen.add(c.id)
            out.append(c)
    return out
