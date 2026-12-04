"""Campaign clustering over the confirmed NetworkX pivot graph."""
from datetime import date
import networkx as nx


def _infer_scam_type(domains, world):
    text_blob = " ".join(
        f"{d} {world.recs[d].get('title', '')} {world.recs[d].get('page_text', '')}"
        for d in domains
    ).lower()
    if "challan" in text_blob or "parivahan" in text_blob or "traffic" in text_blob:
        return "Fake E-Challan"
    if "kyc" in text_blob or "re-verification" in text_blob:
        return "KYC Update Scam"
    if "courier" in text_blob or "parcel" in text_blob or "redelivery" in text_blob:
        return "Courier Redelivery"
    if "task" in text_blob or "loan" in text_blob or "bonus" in text_blob:
        return "Task / Loan App Scam"
    return "Suspected Phishing"


def _parse_d(s):
    try:
        return date.fromisoformat(str(s)[:10])
    except Exception:
        return None


def cluster(world, graph, min_size=2):
    """Find connected campaign clusters in the confirmed NetworkX graph."""
    comps = [sorted(c) for c in nx.connected_components(graph.nx_graph) if len(c) >= min_size]
    comps.sort(key=lambda c: (-len(c), c[0]))

    clusters = []
    domain_to_cluster = {}
    for idx, doms in enumerate(comps, start=1):
        cid = f"C{idx}"
        firsts = sorted(d for d in (_parse_d(world.recs[dom].get("first_seen")) for dom in doms) if d)
        lasts = sorted(d for d in (_parse_d(world.recs[dom].get("last_seen")) for dom in doms) if d)
        active_from = firsts[0].isoformat() if firsts else "N/A"
        active_to = lasts[-1].isoformat() if lasts else "N/A"
        if len(firsts) >= 2 and (firsts[-1] - firsts[0]).days > 0:
            avg_gap = round((firsts[-1] - firsts[0]).days / float(len(doms) - 1), 2)
        else:
            avg_gap = 0.0

        for dom in doms:
            domain_to_cluster[dom] = cid

        clusters.append({
            "cluster": cid,
            "suspected_type": _infer_scam_type(doms, world),
            "domains": len(doms),
            "domain_list": doms,
            "active_from": active_from,
            "active_to": active_to,
            "avg_days_between_new_domains": avg_gap,
        })

    return {
        "clusters": clusters,
        "domain_to_cluster": domain_to_cluster,
    }
