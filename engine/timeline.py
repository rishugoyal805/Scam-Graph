"""Scam Campaign Timeline engine (Feature 3).

Builds chronological infrastructure events (appearances & deactivations of
domains, IPs, payment IDs, phones, and fingerprints) per campaign cluster.
"""
from collections import defaultdict


class CampaignTimeline:
    """Chronological timeline of scam campaign infrastructure."""

    def __init__(self, world, cluster_res):
        self.world = world
        self.cluster_res = cluster_res or {"clusters": [], "domain_to_cluster": {}}
        self._campaigns, self._events = self._build()

    def _build(self):
        campaigns = []
        events = []

        for cl in self.cluster_res.get("clusters", []):
            cid = cl["cluster"]
            doms = cl.get("domain_list") or [
                d for d, c in self.cluster_res.get("domain_to_cluster", {}).items() if c == cid
            ]
            c_events = []

            # Track indicator lifespan within this campaign
            ind_spans = defaultdict(list)  # (itype, val) -> [(first, last, status, dom)]

            for dom in doms:
                rec = self.world.recs.get(dom, {})
                fs = rec.get("first_seen") or ""
                ls = rec.get("last_seen") or ""
                status = rec.get("status", "active")
                if fs:
                    c_events.append({
                        "date": fs,
                        "cluster": cid,
                        "event": "Domain appeared",
                        "indicator": dom,
                        "domain": dom,
                        "type": "domain",
                        "status": status,
                        "details": f"{dom} first observed (wave {rec.get('wave', '?')})",
                    })
                if status == "inactive" and ls:
                    c_events.append({
                        "date": ls,
                        "cluster": cid,
                        "event": "Domain became inactive",
                        "indicator": dom,
                        "domain": dom,
                        "type": "domain",
                        "status": "inactive",
                        "details": f"{dom} last observed before deactivation",
                    })

                for itype, val in self.world.indicators_of(dom):
                    if itype in ("ip", "upi", "phone", "tracker", "cert", "channel"):
                        ind_spans[(itype, val)].append((fs, ls, status, dom))

            for (itype, val), spans in ind_spans.items():
                firsts = sorted(s[0] for s in spans if s[0])
                lasts = sorted(s[1] for s in spans if s[1])
                all_inactive = all(s[2] == "inactive" for s in spans)
                dom_sample = spans[0][3]
                if firsts:
                    c_events.append({
                        "date": firsts[0],
                        "cluster": cid,
                        "event": f"{itype.upper()} appeared",
                        "indicator": val,
                        "domain": dom_sample,
                        "type": itype,
                        "status": "inactive" if all_inactive else "active",
                        "details": f"{itype} {val} first observed across {len(spans)} domain(s) in {cid}",
                    })
                if all_inactive and lasts:
                    c_events.append({
                        "date": lasts[-1],
                        "cluster": cid,
                        "event": f"{itype.upper()} became inactive",
                        "indicator": val,
                        "domain": dom_sample,
                        "type": itype,
                        "status": "inactive",
                        "details": f"{itype} {val} retired after all {len(spans)} associated domain(s) went inactive",
                    })

            c_events.sort(key=lambda e: (e["date"], e["cluster"], e["type"], e["event"], e["indicator"]))
            events.extend(c_events)
            campaigns.append({
                "cluster": cid,
                "suspected_type": cl.get("suspected_type", "Suspected Phishing"),
                "domains": len(doms),
                "first_seen": cl.get("active_from", "N/A"),
                "last_seen": cl.get("active_to", "N/A"),
                "event_count": len(c_events),
            })

        events.sort(key=lambda e: (e["date"], e["cluster"], e["type"], e["event"], e["indicator"]))
        return campaigns, events

    def campaigns(self):
        return list(self._campaigns)

    def events(self, campaign=None):
        if not campaign or str(campaign).lower() == "all":
            return list(self._events)
        return [e for e in self._events if e["cluster"] == campaign]

    def summary(self):
        dates = [e["date"] for e in self._events if e.get("date")]
        date_range = f"{min(dates)} to {max(dates)}" if dates else "N/A"
        return {
            "total_events": len(self._events),
            "campaigns": len(self._campaigns),
            "campaign_ids": [c["cluster"] for c in self._campaigns],
            "date_range": date_range,
        }
