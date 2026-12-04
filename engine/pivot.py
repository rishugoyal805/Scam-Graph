"""Confidence-weighted pivot graph built on NetworkX.

Implements:
- Fan-out discounting: base_weight * min(1, expected_fanout / holders)
- Temporal IP window check: drops IP overlap when active windows are >14 days apart
- Corroboration policy: strong fingerprints link on their own (unless diluted by high fan-out);
  medium/weak clues require a strong match or >=2 independent non-weak types
- Noisy-OR edge aggregation and multiplicative path confidence
"""
import math
import time
from collections import defaultdict
from datetime import date

import networkx as nx

STRONG_TYPES = {"upi", "phone", "tracker", "channel", "cert"}
MEDIUM_TYPES = {"kit", "favicon", "nameserver"}
WEAK_TYPES = {"ip", "asn", "registrar", "cert_issuer"}

# (base_weight, expected_fanout)
WEIGHT_CONFIG = {
    "upi": (0.94, 8),
    "phone": (0.93, 8),
    "tracker": (0.92, 8),
    "channel": (0.90, 8),
    "cert": (0.90, 8),
    "kit": (0.68, 12),
    "favicon": (0.65, 10),
    "nameserver": (0.58, 10),
    "ip": (0.45, 6),
    "asn": (0.25, 10),
    "registrar": (0.25, 10),
    "cert_issuer": (0.20, 12),
}

IP_MAX_GAP_DAYS = 14
HOSTING_ONLY_FLAT = 0.15


def _parse_date(s):
    try:
        return date.fromisoformat(str(s)[:10])
    except Exception:
        return None


def _ip_gap_days(rec_a, rec_b):
    fa, la = _parse_date(rec_a.get("first_seen")), _parse_date(rec_a.get("last_seen"))
    fb, lb = _parse_date(rec_b.get("first_seen")), _parse_date(rec_b.get("last_seen"))
    if not (fa and la and fb and lb):
        return 0
    if la < fa:
        fa, la = la, fa
    if lb < fb:
        fb, lb = lb, fb
    if la >= fb and lb >= fa:
        return 0
    return (max(fa, fb) - min(la, lb)).days


def indicator_confidence(itype, holders_count):
    base, expected = WEIGHT_CONFIG.get(itype, (0.30, 6))
    if holders_count <= 0:
        return 0.0
    discount = min(1.0, expected / float(holders_count))
    return round(base * discount, 4)


def noisy_or(confidences):
    prod = 1.0
    for c in confidences:
        prod *= (1.0 - max(0.0, min(0.9999, c)))
    return round(1.0 - prod, 4)


class Graph:
    """NetworkX-backed infrastructure pivot engine with decoy suppression."""

    def __init__(self, world):
        self.world = world
        self.nx_graph = nx.Graph()       # Confirmed / corroborated domain links
        self.weak_graph = nx.Graph()     # Uncorroborated / weak / decoy overlaps
        self.rebuild()

    def rebuild(self):
        self.nx_graph = nx.Graph()
        self.weak_graph = nx.Graph()
        for dom, rec in self.world.recs.items():
            self.nx_graph.add_node(dom, **rec)
            self.weak_graph.add_node(dom, **rec)

        pair_evidence = defaultdict(list)
        pair_dropped = defaultdict(list)

        for itype, val_map in self.world.by_indicator.items():
            for val, holders in val_map.items():
                n = len(holders)
                if n < 2:
                    continue
                conf = indicator_confidence(itype, n)
                # Skip ultra-huge universal buckets for pair generation if purely weak,
                # except we still want weak overlaps visible on weak_graph (cap huge fan-out pairs sensibly)
                for i in range(n):
                    u = holders[i]
                    rec_u = self.world.recs[u]
                    for j in range(i + 1, n):
                        v = holders[j]
                        rec_v = self.world.recs[v]
                        if itype == "ip":
                            gap = _ip_gap_days(rec_u, rec_v)
                            if gap > IP_MAX_GAP_DAYS:
                                pair_dropped[(u, v)].append({
                                    "type": "ip",
                                    "value": val,
                                    "holders": n,
                                    "confidence": 0.0,
                                    "reason": f"IP {val} dropped: active windows {gap} days apart (>{IP_MAX_GAP_DAYS}d limit)",
                                })
                                continue
                        pair_evidence[(u, v)].append({
                            "type": itype,
                            "value": val,
                            "holders": n,
                            "confidence": conf,
                            "tier": "strong" if (itype in STRONG_TYPES and conf >= 0.45) else (
                                "medium" if itype in MEDIUM_TYPES else "weak"
                            ),
                        })

        for (u, v), evs in pair_evidence.items():
            strong_evs = [e for e in evs if e["tier"] == "strong"]
            non_weak_types = {e["type"] for e in evs if e["tier"] in ("strong", "medium") and e["confidence"] >= 0.25}
            corroborated = bool(strong_evs) or (len(non_weak_types) >= 2)

            if corroborated:
                # Use strong & corroborated medium/valid IP evidence in noisy-OR
                usable = [e for e in evs if e["tier"] in ("strong", "medium") or e["type"] == "ip"]
                if not usable:
                    usable = evs
                edge_conf = noisy_or([e["confidence"] for e in usable])
                top_evs = sorted(usable, key=lambda x: (-x["confidence"], x["type"]))
                reason = "; ".join(
                    f"Shared {e['type']} {e['value']} ({round(e['confidence'] * 100)}%, {e['holders']} domains)"
                    for e in top_evs[:3]
                )
                self.nx_graph.add_edge(
                    u, v,
                    confidence=edge_conf,
                    corroborated=True,
                    reason=reason,
                    evidence=top_evs,
                )
            else:
                # Weak / uncorroborated / high-fanout overlap -> never link in nx_graph
                only_hosting = all(e["type"] in ("ip", "asn", "registrar", "cert_issuer") for e in evs)
                weak_conf = HOSTING_ONLY_FLAT if only_hosting else max(e["confidence"] for e in evs)
                top_evs = sorted(evs, key=lambda x: (-x["confidence"], x["type"]))
                why_parts = []
                for e in top_evs[:2]:
                    if e["type"] in STRONG_TYPES and e["confidence"] < 0.45:
                        why_parts.append(
                            f"Shared {e['type']} {e['value']} diluted by high fan-out ({e['holders']} domains, {round(e['confidence']*100)}%)"
                        )
                    elif e["type"] in MEDIUM_TYPES:
                        why_parts.append(
                            f"Shared {e['type']} {e['value']} without corroboration ({e['holders']} domains)"
                        )
                    else:
                        why_parts.append(
                            f"Hosting/weak overlap only ({e['type']} {e['value']}, flat {round(weak_conf*100)}%)"
                        )
                self.weak_graph.add_edge(
                    u, v,
                    confidence=round(weak_conf, 4),
                    corroborated=False,
                    reason="; ".join(why_parts),
                    evidence=top_evs,
                )

        # Record dropped IP edges on weak_graph if no other edge exists
        for (u, v), drops in pair_dropped.items():
            if not self.nx_graph.has_edge(u, v) and not self.weak_graph.has_edge(u, v):
                self.weak_graph.add_edge(
                    u, v,
                    confidence=0.0,
                    corroborated=False,
                    reason=drops[0]["reason"],
                    evidence=drops,
                    dropped=True,
                )

    def edge_info(self, u, v):
        if self.nx_graph.has_edge(u, v):
            return dict(self.nx_graph[u][v])
        if self.weak_graph.has_edge(u, v):
            return dict(self.weak_graph[u][v])
        return None

    def pivot(self, seed, threshold=0.45):
        """Run confidence-weighted multi-hop pivot from a domain or indicator seed."""
        t0 = time.perf_counter()
        lookup = self.world.lookup(seed)
        if not lookup["found"]:
            return {
                "seed_type": "unknown",
                "seed_value": seed,
                "threshold": threshold,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
                "notes": [f"Seed '{seed}' was not found in the loaded dataset."],
                "domains": [],
                "indicators": [],
                "flags": [],
                "not_used": [],
                "edges": [],
            }

        seed_type = lookup["kind"]
        seed_value = lookup["value"]
        start_domains = lookup["domains"]
        notes = []

        # If seed is a weak/generic indicator on its own, do not pivot across weak links
        if seed_type != "domain":
            ind_conf = indicator_confidence(seed_type, len(start_domains))
            if seed_type in WEAK_TYPES or (seed_type in MEDIUM_TYPES and len(start_domains) > 12) or (
                seed_type in STRONG_TYPES and ind_conf < 0.45
            ):
                notes.append(
                    f"Seed {seed_type} '{seed_value}' has low/diluted confidence ({round(ind_conf*100)}% across {len(start_domains)} domains); weak evidence does not auto-link."
                )

        # Dijkstra maximizing multiplicative path confidence (minimizing -log(conf))
        import heapq
        best = {}
        parent = {}
        pq = []

        if seed_type == "domain":
            d0 = start_domains[0]
            best[d0] = (1.0, 0)  # (conf, hops)
            parent[d0] = None
            heapq.heappush(pq, (0.0, 0, d0))
        else:
            ind_conf = indicator_confidence(seed_type, len(start_domains))
            init_conf = ind_conf if (seed_type in STRONG_TYPES and ind_conf >= 0.45) else max(0.5, ind_conf)
            for d0 in start_domains:
                best[d0] = (init_conf, 1)
                parent[d0] = {
                    "from": f"{seed_type}:{seed_value}",
                    "to": d0,
                    "edge_confidence": init_conf,
                    "confidence": init_conf,
                    "reason": f"Seed {seed_type} {seed_value} present on {d0}",
                    "evidence": [{"type": seed_type, "value": seed_value, "confidence": init_conf, "holders": len(start_domains)}],
                }
                if init_conf >= threshold:
                    heapq.heappush(pq, (-math.log(max(init_conf, 1e-9)), 1, d0))

        while pq:
            neg_log, hops, u = heapq.heappop(pq)
            curr_conf, curr_hops = best[u]
            if hops > curr_hops:
                continue
            for v in self.nx_graph.neighbors(u):
                edata = self.nx_graph[u][v]
                econf = edata["confidence"]
                new_conf = round(curr_conf * econf, 4)
                new_hops = curr_hops + 1
                if new_conf < threshold:
                    continue
                prev = best.get(v)
                if prev is None or new_conf > prev[0] + 1e-9 or (abs(new_conf - prev[0]) < 1e-9 and new_hops < prev[1]):
                    best[v] = (new_conf, new_hops)
                    parent[v] = {
                        "from": u,
                        "to": v,
                        "edge_confidence": econf,
                        "confidence": new_conf,
                        "reason": edata["reason"],
                        "evidence": edata["evidence"],
                    }
                    heapq.heappush(pq, (-math.log(max(new_conf, 1e-9)), new_hops, v))

        # Collect linked domains sorted by confidence desc, hops asc, domain asc
        linked_domains = []
        for d, (conf, hops) in best.items():
            if conf < threshold and seed_type != "domain":
                continue
            path = []
            cur = d
            while parent.get(cur) is not None:
                step = parent[cur]
                path.append(step)
                nxt = step["from"]
                if nxt not in parent:
                    break
                cur = nxt
            path.reverse()
            linked_domains.append({
                "domain": d,
                "confidence": round(conf, 4),
                "hops": hops,
                "path": path,
            })

        linked_domains.sort(key=lambda x: (-x["confidence"], x["hops"], x["domain"]))
        linked_set = {d["domain"] for d in linked_domains}

        # Collect indicators across linked domains
        ind_map = defaultdict(list)
        for d in sorted(linked_set):
            for itype, val in self.world.indicators_of(d):
                ind_map[(itype, val)].append(d)

        indicators = []
        for (itype, val), found_on in ind_map.items():
            total_holders = self.world.holders(itype, val)
            conf = indicator_confidence(itype, len(total_holders))
            indicators.append({
                "type": itype,
                "value": val,
                "confidence": conf,
                "found_on": found_on,
                "total_holders": len(total_holders),
            })
        indicators.sort(key=lambda x: (-x["confidence"], -len(x["found_on"]), x["type"], x["value"]))

        # Confirmed edges among linked domains
        edges = []
        for u in sorted(linked_set):
            for v in self.nx_graph.neighbors(u):
                if v in linked_set and u < v:
                    ed = self.nx_graph[u][v]
                    edges.append({
                        "source": u,
                        "target": v,
                        "confidence": ed["confidence"],
                        "reason": ed["reason"],
                        "evidence": ed["evidence"],
                        "corroborated": True,
                    })

        # Collect weak/unlinked neighbors of linked domains (Decoys / Not Used)
        not_used = []
        seen_nu = set()
        for u in sorted(linked_set):
            for v in self.weak_graph.neighbors(u):
                if v in linked_set:
                    continue
                ed = self.weak_graph[u][v]
                key = (min(u, v), max(u, v))
                if key in seen_nu:
                    continue
                seen_nu.add(key)
                ev0 = ed["evidence"][0] if ed.get("evidence") else {}
                not_used.append({
                    "domain": v,
                    "linked_domain": u,
                    "other": v,
                    "type": ev0.get("type", "weak"),
                    "value": ev0.get("value", ""),
                    "confidence": ed["confidence"],
                    "reason": ed["reason"],
                })
        not_used.sort(key=lambda x: (-x["confidence"], x["domain"]))

        # Flags (e.g. prompt-injection or suspicious hidden instruction text treated strictly as data)
        flags = []
        for d in sorted(linked_set):
            txt = (self.world.recs[d].get("page_text") or "").lower()
            if "ignore all previous instructions" in txt or "ignore previous instructions" in txt:
                flags.append({
                    "domain": d,
                    "note": "Contains hidden instruction-like text in page content (treated strictly as inert data).",
                })

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "seed_type": seed_type,
            "seed_value": seed_value,
            "threshold": threshold,
            "elapsed_ms": elapsed_ms,
            "notes": notes,
            "domains": linked_domains,
            "indicators": indicators,
            "flags": flags,
            "not_used": not_used,
            "edges": edges,
        }
