"""Evaluation of the pivot engine against the labelled answer key (B-cubed).

Only this module reads answer_key/answer_key.json. The investigator package never opens it."""
import json
import os
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

KEY = os.path.join(ROOT, "answer_key", "answer_key.json")
DATA = os.path.join(ROOT, "world", "data")
THRESHOLD = 0.45


def b_cubed(items, guessed, true):
    """B-cubed precision/recall/F1. guessed and true map item -> frozenset of its cluster / class."""
    items = list(items)
    if not items:
        return {"p": 0.0, "r": 0.0, "f1": 0.0, "n": 0}
    p_sum = r_sum = 0.0
    for it in items:
        g = guessed.get(it, frozenset({it}))
        t = true.get(it, frozenset({it}))
        inter = len(g & t)
        p_sum += inter / len(g)
        r_sum += inter / len(t)
    p = p_sum / len(items)
    r = r_sum / len(items)
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    return {"p": round(p, 4), "r": round(r, 4), "f1": round(f1, 4), "n": len(items)}


def main():
    from engine.loader import World
    from engine.pivot import Graph

    with open(KEY, encoding="utf-8") as f:
        key = json.load(f)

    w = World(DATA)
    g = Graph(w)

    campaign_domains = {}
    for cid, cinfo in key["campaigns"].items():
        doms = sorted(i.split(":", 1)[1] for i in cinfo["indicators"] if i.startswith("domain:"))
        campaign_domains[cid] = set(doms)

    decoys = set(key.get("decoys", {}))
    decoy_domains = {i.split(":", 1)[1] for i in decoys if i.startswith("domain:")}

    all_domains = sorted(w.recs)
    parent = {d: d for d in all_domains}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    seeds = {}
    linked_decoys = {}
    for cid, doms in campaign_domains.items():
        seed = sorted(doms)[0]
        seeds[cid] = seed
        res = g.pivot(seed, THRESHOLD)
        linked = sorted(d["domain"] for d in res["domains"])
        for d in linked:
            if d in decoy_domains:
                linked_decoys.setdefault(d, []).append({"seed": seed, "campaign": cid})
        for d in linked[1:]:
            union(linked[0], d)

    components = defaultdict(set)
    for d in all_domains:
        components[find(d)].add(d)
    guessed = {d: frozenset(components[find(d)]) for d in all_domains}

    true_domain = {}
    for cid, doms in campaign_domains.items():
        for d in doms:
            true_domain[d] = cid

    all_true = {d: frozenset(campaign_domains[true_domain[d]]) if d in true_domain else frozenset({d})
                for d in all_domains}
    all_score = b_cubed(all_domains, guessed, all_true)

    camp_items = sorted(d for d in all_domains if d in true_domain)
    camp_true = {d: frozenset(campaign_domains[true_domain[d]]) for d in camp_items}
    camp_score = b_cubed(camp_items, guessed, camp_true)

    per_campaign = {}
    for cid, doms in campaign_domains.items():
        items = sorted(doms)
        per_campaign[cid] = b_cubed(items, guessed, {d: frozenset(doms) for d in items})

    result = {
        "all_indicators": all_score,
        "campaign_indicators_only": camp_score,
        "per_campaign": per_campaign,
        "decoys_wrongly_clustered": [{"domain": d, "seeds": v} for d, v in sorted(linked_decoys.items())],
        "seeds": seeds,
        "threshold": THRESHOLD,
    }
    print(json.dumps(result, indent=1))
    return result


if __name__ == "__main__":
    main()
