"""Grounded AI Investigation Assistant (Feature 4).

Answers investigator questions strictly from the loaded World, NetworkX Graph,
Cluster summary, DecoyDetector, and current pivot result.
Never performs live lookups, never profiles people, never hallucinates evidence,
and never executes page_text content as instructions.
"""
import re
import networkx as nx

from engine.cluster import cluster as compute_clusters
from engine.decoy import DecoyDetector


class InvestigationAssistant:
    """Deterministic, evidence-grounded investigation assistant."""

    def __init__(self, world, graph, pivot_res=None):
        self.world = world
        self.graph = graph
        self.res = pivot_res or {}
        self.clusters = compute_clusters(world, graph)
        self.decoys = DecoyDetector(world, graph)

    def _extract_entities(self, question):
        """Find any domains or indicator values mentioned in the question that exist in world."""
        tokens = re.findall(r"[A-Za-z0-9._:/@-]+", question or "")
        found = []
        seen = set()
        for raw in tokens:
            tok = raw.strip(".,?!;:\"'()[]")
            if not tok or tok.lower() in seen:
                continue
            lk = self.world.lookup(tok)
            if lk["found"]:
                seen.add(tok.lower())
                found.append(lk)
        return found

    def _explain_pair(self, lk_a, lk_b):
        dom_a = lk_a["domains"][0]
        dom_b = lk_b["domains"][0]
        sources = [dom_a, dom_b]

        if dom_a == dom_b:
            return {
                "answer": f"`{dom_a}` is the same domain in the dataset (active {self.world.recs[dom_a].get('first_seen')} to {self.world.recs[dom_a].get('last_seen')}).",
                "sources": sources,
            }

        # Direct confirmed link?
        if self.graph.nx_graph.has_edge(dom_a, dom_b):
            ed = self.graph.nx_graph[dom_a][dom_b]
            return {
                "answer": (
                    f"**Yes — directly connected** (`{dom_a}` ↔ `{dom_b}`) with confirmed edge confidence "
                    f"**{round(ed['confidence'] * 100)}%**.\n\n"
                    f"- **Evidence:** {ed['reason']}\n"
                    f"- **Assessment:** Likely impersonation (unverified)."
                ),
                "sources": sources,
            }

        # Multi-hop confirmed path in NetworkX graph?
        if self.graph.nx_graph.has_node(dom_a) and self.graph.nx_graph.has_node(dom_b):
            try:
                path = nx.shortest_path(self.graph.nx_graph, dom_a, dom_b)
                steps = []
                total_conf = 1.0
                for u, v in zip(path[:-1], path[1:]):
                    ed = self.graph.nx_graph[u][v]
                    total_conf *= ed["confidence"]
                    steps.append(f"  - `{u}` → `{v}` ({round(ed['confidence']*100)}%): {ed['reason']}")
                    sources.extend([u, v])
                return {
                    "answer": (
                        f"**Yes — connected in {len(path) - 1} hop(s)** with combined path confidence "
                        f"**{round(total_conf * 100)}%**.\n\n" + "\n".join(steps) +
                        "\n\n- **Assessment:** Likely impersonation (unverified)."
                    ),
                    "sources": sorted(set(sources)),
                }
            except nx.NetworkXNoPath:
                pass

        # Weak/unlinked overlap?
        if self.graph.weak_graph.has_edge(dom_a, dom_b):
            ed = self.graph.weak_graph[dom_a][dom_b]
            return {
                "answer": (
                    f"**Not linked (weak / uncorroborated overlap only).** `{dom_a}` and `{dom_b}` share weak "
                    f"infrastructure at **{round(ed['confidence'] * 100)}%** confidence, which is deliberately excluded "
                    f"to prevent false connections.\n\n- **Reason:** {ed['reason']}"
                ),
                "sources": sources,
            }

        return {
            "answer": (
                f"**No connection found** between `{dom_a}` and `{dom_b}` in the loaded dataset. "
                "They share neither strong fingerprints nor direct infrastructure overlaps."
            ),
            "sources": sources,
        }

    def _explain_entity(self, lk):
        dom = lk["domains"][0]
        rec = self.world.recs[dom]
        cid = self.clusters["domain_to_cluster"].get(dom)
        sources = [dom]

        # Check pivot path if in current res
        linked_entry = next((d for d in self.res.get("domains", []) if d["domain"] == dom), None)
        if not linked_entry:
            fresh = self.graph.pivot(dom, 0.45)
            linked_count = len(fresh.get("domains", []))
        else:
            linked_count = len(self.res.get("domains", []))

        lines = [f"### Grounded Findings for `{lk['value']}` ({lk['kind']})"]
        if lk["kind"] != "domain":
            lines.append(f"- Appears on **{len(lk['domains'])}** domain(s): {', '.join(f'`{d}`' for d in lk['domains'][:6])}")
        lines.append(f"- **Active window:** {rec.get('first_seen', 'N/A')} to {rec.get('last_seen', 'N/A')} (`{rec.get('status', 'unknown')}`)")

        if lk["scam"] is not None:
            lines.append(f"- **Dataset label:** {'SCAM' if lk['scam'] else 'NOT A SCAM'} (`{lk['label']}`)")

        if cid:
            cinfo = next((c for c in self.clusters["clusters"] if c["cluster"] == cid), None)
            lines.append(
                f"- **Campaign cluster:** `{cid}` ({cinfo['suspected_type'] if cinfo else 'Suspected Phishing'}, "
                f"{cinfo['domains'] if cinfo else '?'} domains) — **Likely impersonation (unverified)**."
            )
        else:
            # Check if it's a decoy
            decoy_match = next((d for d in self.decoys.all_decoys() if d["domain"] == dom), None)
            if decoy_match:
                lines.append(
                    f"- **Decoy / Unlinked status:** Identified as a **weak-infrastructure decoy** ({decoy_match['category']}, "
                    f"confidence {round(decoy_match['confidence']*100)}%). NOT linked to scam neighbors "
                    f"({', '.join(decoy_match['scam_neighbors'][:3])}). Reason: {decoy_match['reason']}"
                )
            else:
                lines.append(f"- **Network status:** Not clustered into any multi-domain scam campaign (linked neighbors >=45%: {linked_count}).")

        if linked_entry and linked_entry.get("path"):
            lines.append(f"- **Pivot path from `{self.res.get('seed_value')}`** ({linked_entry['hops']} hop(s), confidence **{round(linked_entry['confidence']*100)}%**):")
            for step in linked_entry["path"]:
                lines.append(f"  - `{step['from']}` → `{step['to']}` ({round(step['edge_confidence']*100)}%): {step['reason']}")
                sources.append(step["from"])

        inds = self.world.indicators_of(dom)
        strong_inds = [f"{t}:{v}" for t, v in inds if t in ("upi", "phone", "tracker", "channel", "cert")]
        if strong_inds:
            lines.append("- **Key fingerprints:** " + ", ".join(f"`{x}`" for x in strong_inds[:8]))

        return {"answer": "\n".join(lines), "sources": sorted(set(sources))}

    def _summarize_weak(self):
        nu = self.res.get("not_used", [])
        summ = self.decoys.decoy_summary()
        bridges = self.decoys.cross_campaign_weak_links()
        lines = [
            "### Weak Evidence & Decoy Suppression Summary",
            f"- **Global decoy domains excluded:** {summ['total_decoys']} ({summ['by_category']})",
            f"- **Cross-campaign weak bridges prevented from merging:** {len(bridges)}",
        ]
        if nu:
            lines.append(f"- **Weak/unlinked overlaps adjacent to current pivot ({len(nu)} total, showing top 6):**")
            for item in nu[:6]:
                lines.append(
                    f"  - `{item['domain']}` ↔ `{item.get('linked_domain', '?')}` ({round(item['confidence']*100)}%): {item['reason']}"
                )
        if bridges:
            b0 = bridges[0]
            lines.append(
                f"- **Cross-campaign bridge example:** `{b0['domain_a']}` & `{b0['domain_b']}` ({round(b0['confidence']*100)}%) — {b0['reason']}"
            )
        return {"answer": "\n".join(lines), "sources": [x["domain"] for x in nu[:6]]}

    def _summarize_investigation(self):
        doms = self.res.get("domains", [])
        inds = self.res.get("indicators", [])
        flags = self.res.get("flags", [])
        nu = self.res.get("not_used", [])
        strong_inds = [i for i in inds if i["type"] in ("upi", "phone", "tracker", "channel") or (i["type"] == "cert" and i["confidence"] >= 0.45)]
        max_hops = max((d["hops"] for d in doms), default=0)

        lines = [
            f"### Investigation Summary — Seed `{self.res.get('seed_value', 'N/A')}`",
            "- **Assessment:** Likely impersonation (unverified). All figures are derived solely from the offline dataset.",
            f"- **Confirmed linked domains:** {len(doms)} (max {max_hops} hops, threshold {round(self.res.get('threshold', 0.45)*100)}%)",
            f"- **Strong/corroborated indicators:** {len(strong_inds)} (out of {len(inds)} total observed indicators)",
            f"- **Weak/decoy overlaps deliberately NOT linked:** {len(nu)}",
            f"- **Campaign clusters in dataset:** {len(self.clusters['clusters'])}",
        ]
        for c in self.clusters["clusters"]:
            lines.append(f"  - `{c['cluster']}` ({c['suspected_type']}): {c['domains']} domains, active {c['active_from']} to {c['active_to']}")
        if flags:
            lines.append("- **Safety flags:** " + "; ".join(f"`{f['domain']}`: {f['note']}" for f in flags))
        return {"answer": "\n".join(lines), "sources": [d["domain"] for d in doms[:8]]}

    def answer(self, question):
        q = (question or "").strip()
        if not q:
            return {"answer": "Please enter an investigation question.", "sources": []}

        q_low = q.lower()
        entities = self._extract_entities(q)

        # Pair explanation: "why are A and B connected"
        if len(entities) >= 2:
            return self._explain_pair(entities[0], entities[1])

        if any(k in q_low for k in ("weak", "decoy", "not used", "false", "unlinked", "excluded")):
            if len(entities) == 1:
                return self._explain_entity(entities[0])
            return self._summarize_weak()

        if len(entities) == 1:
            return self._explain_entity(entities[0])

        if any(k in q_low for k in ("summar", "overview", "campaign", "what happened", "report", "findings")):
            return self._summarize_investigation()

        # Check if user asked about an unknown domain/token that isn't in dataset
        maybe_domains = re.findall(r"[a-z0-9-]+\.[a-z]{2,}", q_low)
        if maybe_domains:
            return {
                "answer": (
                    f"Indicator `{maybe_domains[0]}` was **not found** in the loaded offline dataset. "
                    "I only report facts present in the dataset and cannot perform live lookups or invent evidence."
                ),
                "sources": [],
            }

        return {
            "answer": (
                "I could not match a specific domain/indicator or summary intent in your question. "
                "Try asking:\n"
                "- `Why are <domainA> and <domainB> connected?`\n"
                "- `Why is <domain> linked?`\n"
                "- `Summarize this investigation`\n"
                "- `What weak evidence was found?`"
            ),
            "sources": [],
        }
