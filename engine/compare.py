"""Scam Network Comparison engine (Feature 5).

Compares two suspicious domains across strong fingerprints, weak infrastructure,
direct/multi-hop links, common connected neighbors, and unique attributes.
"""
import networkx as nx

from engine.loader import ALL_IND_TYPES
from engine.pivot import STRONG_TYPES, indicator_confidence


class NetworkComparator:
    """Compare two domains in the loaded World & Graph."""

    def __init__(self, world, graph):
        self.world = world
        self.graph = graph

    def _ind_map(self, domain):
        m = {}
        for itype in ALL_IND_TYPES:
            vals = [v for t, v in self.world.indicators_of(domain) if t == itype]
            if vals:
                m[itype] = set(vals)
        return m

    def compare(self, domain_a, domain_b):
        a = (domain_a or "").strip().lower()
        b = (domain_b or "").strip().lower()
        if a not in self.world.recs:
            return {"error": f"Domain '{domain_a}' not found in dataset."}
        if b not in self.world.recs:
            return {"error": f"Domain '{domain_b}' not found in dataset."}

        map_a = self._ind_map(a)
        map_b = self._ind_map(b)

        strong_shared = []
        weak_shared = []
        only_a = []
        only_b = []

        for itype in ALL_IND_TYPES:
            sa = map_a.get(itype, set())
            sb = map_b.get(itype, set())
            inter = sorted(sa & sb)
            diff_a = sorted(sa - sb)
            diff_b = sorted(sb - sa)

            if inter:
                entries = []
                has_strong = False
                for val in inter:
                    deg = len(self.world.holders(itype, val))
                    conf = indicator_confidence(itype, deg)
                    entries.append({"value": val, "degree": deg, "confidence": conf})
                    if itype in STRONG_TYPES and conf >= 0.45:
                        has_strong = True
                bucket = strong_shared if has_strong else weak_shared
                bucket.append({"type": itype, "values": entries})

            if diff_a:
                only_a.append({"type": itype, "values": diff_a})
            if diff_b:
                only_b.append({"type": itype, "values": diff_b})

        direct_link = self.graph.edge_info(a, b)
        path_between = None
        if self.graph.nx_graph.has_node(a) and self.graph.nx_graph.has_node(b):
            try:
                path_between = nx.shortest_path(self.graph.nx_graph, a, b)
            except nx.NetworkXNoPath:
                path_between = None

        nbrs_a = set(self.graph.nx_graph.neighbors(a)) if self.graph.nx_graph.has_node(a) else set()
        nbrs_b = set(self.graph.nx_graph.neighbors(b)) if self.graph.nx_graph.has_node(b) else set()
        common_neighbors = sorted(nbrs_a & nbrs_b)

        n_strong = sum(len(s["values"]) for s in strong_shared)
        n_weak = sum(len(s["values"]) for s in weak_shared)
        if direct_link and direct_link.get("corroborated"):
            rel = f"Directly linked ({round(direct_link['confidence']*100)}% confidence)."
        elif path_between:
            rel = f"Indirectly connected across {len(path_between) - 1} confirmed hop(s)."
        elif direct_link:
            rel = f"Weak/uncorroborated overlap only ({round(direct_link['confidence']*100)}% — NOT linked)."
        else:
            rel = "No confirmed or weak connection between these two domains."

        summary = (
            f"Comparison of {a} vs {b}: {rel} "
            f"Shared strong fingerprints: {n_strong}; shared weak/uncorroborated infrastructure: {n_weak}; "
            f"common confirmed neighbors: {len(common_neighbors)}."
        )

        return {
            "domain_a": a,
            "domain_b": b,
            "summary": summary,
            "direct_link": direct_link,
            "path_between": path_between,
            "common_neighbors": common_neighbors,
            "strong_shared": strong_shared,
            "weak_shared": weak_shared,
            "only_a": only_a,
            "only_b": only_b,
        }
