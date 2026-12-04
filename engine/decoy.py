"""Decoy Detection Engine (Feature 1).

Identifies legitimate websites that share weak or diluted infrastructure with
suspicious/clustered domains while having NO strong corroborated link into those
scam campaigns, preventing false connections.
"""
from collections import Counter
import networkx as nx


class DecoyDetector:
    """Detects shared-infrastructure look-alike / decoy domains."""

    def __init__(self, world, graph):
        self.world = world
        self.graph = graph
        self._scam_domains = self._identify_campaign_domains()
        self._decoys = self._detect()

    def _identify_campaign_domains(self):
        scam = set()
        for comp in nx.connected_components(self.graph.nx_graph):
            if len(comp) >= 2:
                scam.update(comp)
        return scam

    def _classify_category(self, edata):
        evs = edata.get("evidence") or []
        reason = (edata.get("reason") or "").lower()
        if edata.get("dropped") or "days apart" in reason:
            return "Reassigned IP (>14d gap)"
        types = {e.get("type") for e in evs}
        if "cert" in types:
            return "Generic CDN Certificate"
        if "kit" in types:
            return "Uncorroborated Phishing Kit"
        if "nameserver" in types:
            return "Shared Registrar / Nameserver"
        if "ip" in types:
            return "Shared Hosting IP"
        return "Weak Infrastructure Overlap"

    def _detect(self):
        by_decoy = {}
        for dom in sorted(self.world.recs):
            if dom in self._scam_domains:
                continue
            if not self.graph.weak_graph.has_node(dom):
                continue
            scam_neighbors = []
            best_edge = None
            for nbr in self.graph.weak_graph.neighbors(dom):
                if nbr in self._scam_domains:
                    scam_neighbors.append(nbr)
                    ed = self.graph.weak_graph[dom][nbr]
                    if best_edge is None or ed["confidence"] > best_edge["confidence"]:
                        best_edge = ed
            if not scam_neighbors or best_edge is None:
                continue

            evs = best_edge.get("evidence") or []
            primary = evs[0] if evs else {}
            itype = primary.get("type", "weak")
            val = primary.get("value", "")
            degree = primary.get("holders", len(self.world.holders(itype, val)) if val else len(scam_neighbors))

            by_decoy[dom] = {
                "domain": dom,
                "type": itype,
                "value": val,
                "degree": degree,
                "confidence": best_edge["confidence"],
                "scam_neighbors": sorted(scam_neighbors),
                "reason": best_edge["reason"],
                "category": self._classify_category(best_edge),
                "evidence_strength": "weak",
            }

        # Also check cross-campaign weak bridges (e.g., Decoy 2: shared kit between two separate campaigns)
        # These stay separate in nx_graph; expose them in summary/notes via weak_bridges()
        return sorted(by_decoy.values(), key=lambda x: (-x["confidence"], x["type"], x["domain"]))

    def cross_campaign_weak_links(self):
        """Return weak overlaps between distinct campaign clusters that were prevented from merging."""
        comp_id = {}
        for idx, comp in enumerate(nx.connected_components(self.graph.nx_graph)):
            if len(comp) >= 2:
                for d in comp:
                    comp_id[d] = idx
        bridges = []
        for u, v, ed in self.graph.weak_graph.edges(data=True):
            cu, cv = comp_id.get(u), comp_id.get(v)
            if cu is not None and cv is not None and cu != cv:
                ev0 = (ed.get("evidence") or [{}])[0]
                bridges.append({
                    "domain_a": u,
                    "domain_b": v,
                    "type": ev0.get("type", "weak"),
                    "value": ev0.get("value", ""),
                    "confidence": ed["confidence"],
                    "reason": ed["reason"],
                })
        return bridges

    def all_decoys(self):
        return list(self._decoys)

    def decoy_summary(self):
        by_type = Counter(d["type"] for d in self._decoys)
        by_cat = Counter(d["category"] for d in self._decoys)
        return {
            "total_decoys": len(self._decoys),
            "by_type": dict(by_type),
            "by_category": dict(by_cat),
            "prevented_cross_campaign_merges": len(self.cross_campaign_weak_links()),
        }
