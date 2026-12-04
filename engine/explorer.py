"""Interactive Scam Network Graph Explorer (Feature 2) using NetworkX + Plotly.

Provides:
- Distinct node styles for domains, IPs, UPI IDs, phone numbers, and fingerprints
- Anti-overlap layout (NetworkX spring + minimum-distance relaxation)
- Detailed hover tooltips on every node
- Click-to-inspect panel with complete connected-indicator details
- Google Maps-style smooth scroll-zoom, drag-pan, zoom buttons, node repositioning,
  search & neighborhood highlighting, and graph reset
- Fully offline HTML output (embeds plotly.js from the local plotly installation)
"""
import html
import json
import math

import networkx as nx
import plotly.graph_objects as go

NODE_STYLE = {
    "seed_domain": {"symbol": "star", "color": "#F59E0B", "size": 24, "label": "Seed Domain"},
    "domain": {"symbol": "circle", "color": "#EF4444", "size": 17, "label": "Linked Domain"},
    "decoy_domain": {"symbol": "circle-open", "color": "#64748B", "size": 14, "label": "Decoy / Unlinked Domain"},
    "ip": {"symbol": "square", "color": "#0EA5E9", "size": 16, "label": "IP Address"},
    "upi": {"symbol": "diamond", "color": "#10B981", "size": 17, "label": "UPI ID"},
    "phone": {"symbol": "triangle-up", "color": "#8B5CF6", "size": 17, "label": "Phone Number"},
    "tracker": {"symbol": "hexagon", "color": "#EC4899", "size": 15, "label": "Tracking Code"},
    "cert": {"symbol": "pentagon", "color": "#14B8A6", "size": 15, "label": "TLS Certificate"},
    "kit": {"symbol": "cross", "color": "#F97316", "size": 15, "label": "Phishing Kit"},
    "favicon": {"symbol": "triangle-down", "color": "#A855F7", "size": 14, "label": "Favicon Hash"},
    "nameserver": {"symbol": "octagon", "color": "#06B6D4", "size": 14, "label": "Nameserver"},
    "channel": {"symbol": "star-diamond", "color": "#22C55E", "size": 16, "label": "Messaging Channel"},
}

FINGERPRINT_TYPES = {"tracker", "cert", "kit", "favicon", "nameserver", "channel"}


def _deoverlap_positions(pos, min_dist=0.22, iterations=80):
    """Push nodes apart iteratively so labels and markers do not overlap."""
    nodes = list(pos.keys())
    coords = {n: [float(pos[n][0]), float(pos[n][1])] for n in nodes}
    n_count = len(nodes)
    if n_count < 2:
        return coords

    for _ in range(iterations):
        moved = False
        for i in range(n_count):
            u = nodes[i]
            xu, yu = coords[u]
            for j in range(i + 1, n_count):
                v = nodes[j]
                xv, yv = coords[v]
                dx = xu - xv
                dy = yu - yv
                dist = math.hypot(dx, dy)
                if dist < 1e-6:
                    dx = 0.01 * ((i % 5) - 2) or 0.01
                    dy = 0.01 * ((j % 5) - 2) or -0.01
                    dist = math.hypot(dx, dy)
                if dist < min_dist:
                    push = (min_dist - dist) * 0.52
                    ux, uy = dx / dist, dy / dist
                    coords[u][0] += ux * push
                    coords[u][1] += uy * push
                    coords[v][0] -= ux * push
                    coords[v][1] -= uy * push
                    xu, yu = coords[u]
                    moved = True
        if not moved:
            break

    # Center coordinates around (0, 0)
    mx = sum(c[0] for c in coords.values()) / n_count
    my = sum(c[1] for c in coords.values()) / n_count
    for c in coords.values():
        c[0] -= mx
        c[1] -= my
    return coords


def build_network_data(world, graph, res, show_weak=True, max_decoys_per_indicator=10):
    """Build NetworkX graph, node metadata, and edge lists for visualization."""
    G = nx.Graph()
    linked_map = {d["domain"]: d for d in res.get("domains", [])}
    linked_set = set(linked_map.keys())
    seed_type = res.get("seed_type", "domain")
    seed_val = res.get("seed_value", "")

    node_meta = {}
    edge_list = []

    def add_node_meta(nid, kind, label, **extra):
        if nid not in G:
            G.add_node(nid)
        meta = {
            "id": nid,
            "kind": kind,
            "label": label,
            "connections": [],
            "weak_connections": [],
        }
        meta.update(extra)
        node_meta[nid] = meta

    # 1. Add linked domains
    for dinfo in res.get("domains", []):
        dom = dinfo["domain"]
        rec = world.recs.get(dom, {})
        is_seed = (seed_type == "domain" and dom == seed_val)
        kind = "seed_domain" if is_seed else "domain"
        why = dinfo["path"][-1]["reason"] if dinfo.get("path") else "Investigation seed"
        add_node_meta(
            f"domain:{dom}",
            kind,
            dom,
            confidence=dinfo["confidence"],
            hops=dinfo["hops"],
            status=rec.get("status", "unknown"),
            first_seen=rec.get("first_seen", ""),
            last_seen=rec.get("last_seen", ""),
            title=rec.get("title", ""),
            asn=rec.get("asn", ""),
            registrar=rec.get("registrar", ""),
            why=why,
            indicators={
                "ips": rec.get("ips", []),
                "upis": rec.get("upis", []),
                "phones": rec.get("phones", []),
                "trackers": rec.get("trackers", []),
                "certs": rec.get("certs", []),
                "channels": rec.get("channels", []),
                "kit": rec.get("kit", ""),
                "favicon": rec.get("favicon", ""),
                "nameservers": rec.get("nameservers", []),
            },
        )

    # 2. Add confirmed domain-to-domain edges
    for ed in res.get("edges", []):
        u, v = f"domain:{ed['source']}", f"domain:{ed['target']}"
        if u in G and v in G:
            G.add_edge(u, v, weight=ed["confidence"])
            edge_list.append({
                "source": u,
                "target": v,
                "kind": "confirmed",
                "confidence": ed["confidence"],
                "reason": ed["reason"],
            })
            node_meta[u]["connections"].append({
                "target": ed["target"], "target_id": v, "type": "domain",
                "confidence": ed["confidence"], "reason": ed["reason"], "strength": "confirmed",
            })
            node_meta[v]["connections"].append({
                "target": ed["source"], "target_id": u, "type": "domain",
                "confidence": ed["confidence"], "reason": ed["reason"], "strength": "confirmed",
            })

    # 3. Add indicator nodes (IPs, UPIs, phones, fingerprints) connected to linked domains
    seen_ind_nodes = set()
    for ind in res.get("indicators", []):
        itype = ind["type"]
        if itype not in ("ip", "upi", "phone", "tracker", "cert", "kit", "favicon", "nameserver", "channel"):
            continue
        found_on = ind.get("found_on", [])
        # Keep indicators shared by >=2 linked domains, or high-value identifiers (upi/phone/channel/tracker)
        if len(found_on) < 2 and itype not in ("upi", "phone", "channel", "ip"):
            continue
        val = ind["value"]
        nid = f"{itype}:{val}"
        if nid not in seen_ind_nodes:
            seen_ind_nodes.add(nid)
            is_weak_ind = (ind["confidence"] < 0.45 and itype in ("cert", "nameserver", "ip"))
            add_node_meta(
                nid,
                itype,
                val,
                confidence=ind["confidence"],
                total_holders=ind.get("total_holders", len(found_on)),
                found_on=found_on,
                why=f"{itype.upper()} observed on {len(found_on)} linked domain(s) (global holders: {ind.get('total_holders', len(found_on))}).",
                is_weak=is_weak_ind,
            )
        for dom in found_on:
            did = f"domain:{dom}"
            if did in G:
                G.add_edge(did, nid, weight=ind["confidence"])
                ekind = "weak" if (ind["confidence"] < 0.45 and itype in ("ip", "cert", "nameserver")) else "indicator"
                reason = f"{dom} uses {itype} {val} (confidence {round(ind['confidence']*100)}%)"
                edge_list.append({
                    "source": did,
                    "target": nid,
                    "kind": ekind,
                    "confidence": ind["confidence"],
                    "reason": reason,
                })
                node_meta[did]["connections"].append({
                    "target": val, "target_id": nid, "type": itype,
                    "confidence": ind["confidence"], "reason": reason,
                    "strength": "weak" if ekind == "weak" else "confirmed",
                })
                node_meta[nid]["connections"].append({
                    "target": dom, "target_id": did, "type": "domain",
                    "confidence": ind["confidence"], "reason": reason,
                    "strength": "weak" if ekind == "weak" else "confirmed",
                })

    # 4. Optionally add weak / decoy domain nodes (dashed lines, deliberately NOT linked)
    if show_weak:
        per_anchor_count = {}
        for nu in res.get("not_used", []):
            dec_dom = nu["domain"]
            anchor_dom = nu.get("linked_domain", "")
            anchor_key = (anchor_dom, nu.get("type", ""), nu.get("value", ""))
            per_anchor_count[anchor_key] = per_anchor_count.get(anchor_key, 0) + 1
            if per_anchor_count[anchor_key] > max_decoys_per_indicator:
                continue

            did = f"domain:{dec_dom}"
            aid = f"domain:{anchor_dom}"
            if did not in node_meta:
                rec = world.recs.get(dec_dom, {})
                add_node_meta(
                    did,
                    "decoy_domain",
                    dec_dom,
                    confidence=nu["confidence"],
                    hops=None,
                    status=rec.get("status", "active"),
                    first_seen=rec.get("first_seen", ""),
                    last_seen=rec.get("last_seen", ""),
                    title=rec.get("title", ""),
                    asn=rec.get("asn", ""),
                    registrar=rec.get("registrar", ""),
                    why=f"DECOY / NOT LINKED: {nu['reason']}",
                    indicators={
                        "ips": rec.get("ips", []),
                        "upis": rec.get("upis", []),
                        "phones": rec.get("phones", []),
                        "trackers": rec.get("trackers", []),
                        "certs": rec.get("certs", []),
                        "channels": rec.get("channels", []),
                        "kit": rec.get("kit", ""),
                        "favicon": rec.get("favicon", ""),
                        "nameservers": rec.get("nameservers", []),
                    },
                )
            if aid in G:
                G.add_edge(aid, did, weight=0.15)
                edge_list.append({
                    "source": aid,
                    "target": did,
                    "kind": "weak",
                    "confidence": nu["confidence"],
                    "reason": nu["reason"],
                })
                node_meta[aid]["weak_connections"].append({
                    "target": dec_dom, "target_id": did, "type": nu.get("type", "weak"),
                    "confidence": nu["confidence"], "reason": nu["reason"],
                })
                node_meta[did]["weak_connections"].append({
                    "target": anchor_dom, "target_id": aid, "type": nu.get("type", "weak"),
                    "confidence": nu["confidence"], "reason": nu["reason"],
                })

    # Compute anti-overlap layout
    if len(G.nodes) > 0:
        k_val = max(0.85, 2.6 / math.sqrt(max(1, len(G.nodes))))
        raw_pos = nx.spring_layout(G, k=k_val, iterations=140, seed=42, weight="weight")
        pos = _deoverlap_positions(raw_pos, min_dist=0.22, iterations=90)
    else:
        pos = {}

    return G, pos, node_meta, edge_list


def build_plotly_figure(world, graph, res, show_weak=True):
    """Return (go.Figure, pos, node_meta, edge_list) using Plotly."""
    G, pos, node_meta, edge_list = build_network_data(world, graph, res, show_weak=show_weak)
    fig = go.Figure()

    # Group edges into 3 visual layers: weak dashed, indicator solid-thin, confirmed strong-thick
    for ekind, dash, color, width, name in [
        ("weak", "dash", "rgba(148, 163, 184, 0.55)", 1.3, "Weak / Decoy (Not Linked)"),
        ("indicator", "dot", "rgba(56, 189, 248, 0.45)", 1.4, "Indicator Link"),
        ("confirmed", "solid", "rgba(248, 113, 113, 0.78)", 2.6, "Confirmed Scam Link"),
    ]:
        ex, ey, hover = [], [], []
        for ed in edge_list:
            if ed["kind"] != ekind:
                continue
            x0, y0 = pos[ed["source"]]
            x1, y1 = pos[ed["target"]]
            ex.extend([x0, x1, None])
            ey.extend([y0, y1, None])
            hover.extend([ed["reason"], ed["reason"], None])
        if ex:
            fig.add_trace(go.Scatter(
                x=ex, y=ey,
                mode="lines",
                line=dict(width=width, color=color, dash=dash),
                hoverinfo="none",
                name=name,
                showlegend=True,
                meta={"trace_role": "edge", "edge_kind": ekind},
            ))

    # Group nodes by style kind
    by_kind = {}
    for nid, meta in node_meta.items():
        by_kind.setdefault(meta["kind"], []).append(nid)

    for kind, style in NODE_STYLE.items():
        nids = by_kind.get(kind, [])
        if not nids:
            continue
        nx_vals, ny_vals, texts, hovers, custom = [], [], [], [], []
        for nid in nids:
            m = node_meta[nid]
            x, y = pos[nid]
            nx_vals.append(x)
            ny_vals.append(y)
            short_lbl = m["label"] if len(m["label"]) <= 28 else m["label"][:25] + "..."
            texts.append(short_lbl)
            conns = len(m["connections"])
            weak_c = len(m["weak_connections"])
            conf_str = f"{round(m.get('confidence', 0) * 100)}%" if m.get("confidence") is not None else "N/A"
            lines = [
                f"<b>{html.escape(m['label'])}</b>",
                f"Type: {style['label']}",
                f"Confidence: {conf_str}",
            ]
            if m.get("status"):
                lines.append(f"Status: {m['status']} ({m.get('first_seen', '')} → {m.get('last_seen', '')})")
            if m.get("hops") is not None:
                lines.append(f"Hops from seed: {m['hops']}")
            lines.append(f"Connected indicators/nodes: {conns} confirmed, {weak_c} weak/decoy")
            if m.get("why"):
                lines.append(f"Detail: {html.escape(str(m['why'])[:130])}")
            hovers.append("<br>".join(lines))
            custom.append(nid)

        fig.add_trace(go.Scatter(
            x=nx_vals,
            y=ny_vals,
            mode="markers+text",
            name=style["label"],
            text=texts,
            textposition="top center",
            textfont=dict(size=10, color="#E2E8F0"),
            hovertext=hovers,
            hoverinfo="text",
            customdata=custom,
            marker=dict(
                symbol=style["symbol"],
                size=style["size"],
                color=style["color"],
                line=dict(width=2, color="#0F172A"),
            ),
            meta={"trace_role": "node", "node_kind": kind},
        ))

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#0B1120",
        plot_bgcolor="#0F172A",
        dragmode="pan",
        hovermode="closest",
        margin=dict(l=10, r=10, t=10, b=10),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.01,
            xanchor="left",
            x=0.0,
            font=dict(size=11, color="#CBD5E1"),
            bgcolor="rgba(15, 23, 42, 0.85)",
        ),
        xaxis=dict(showgrid=True, gridcolor="rgba(51,65,85,0.28)", zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=True, gridcolor="rgba(51,65,85,0.28)", zeroline=False, showticklabels=False, scaleanchor="x", scaleratio=1),
        height=660,
    )
    return fig, pos, node_meta, edge_list


def build_html(world, graph, res, show_weak=True):
    """Build self-contained offline interactive HTML with Google Maps controls, search, click inspector, and node repositioning."""
    fig, pos, node_meta, edge_list = build_plotly_figure(world, graph, res, show_weak=show_weak)
    # Use include_plotlyjs=True so the HTML works 100% offline with zero external CDN dependencies
    plotly_div = fig.to_html(
        include_plotlyjs=True,
        full_html=False,
        div_id="scam-plotly-graph",
        config={
            "scrollZoom": True,
            "displayModeBar": False,
            "doubleClick": "reset",
            "responsive": True,
        },
    )

    payload = {
        "nodes": node_meta,
        "edges": edge_list,
        "positions": pos,
        "styles": NODE_STYLE,
    }
    payload_json = json.dumps(payload).replace("</", "<\\/")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Interactive Scam Network Graph</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 0; background: #0B1120; color: #E2E8F0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    overflow: hidden;
  }}
  #wrap {{ position: relative; width: 100%; height: 700px; background: #0F172A; border: 1px solid #1E293B; border-radius: 10px; overflow: hidden; }}
  #graph-host {{ width: 100%; height: 100%; }}
  .hud-top {{
    position: absolute; top: 12px; left: 12px; z-index: 20;
    display: flex; gap: 8px; flex-wrap: wrap; align-items: center;
    background: rgba(15, 23, 42, 0.9); border: 1px solid #334155; border-radius: 8px;
    padding: 8px 10px; backdrop-filter: blur(6px);
  }}
  .hud-top input {{
    background: #1E293B; color: #F8FAFC; border: 1px solid #475569; border-radius: 6px;
    padding: 6px 10px; width: 250px; font-size: 13px; outline: none;
  }}
  .hud-top input:focus {{ border-color: #38BDF8; }}
  .btn {{
    background: #1E293B; color: #E2E8F0; border: 1px solid #475569; border-radius: 6px;
    padding: 6px 10px; font-size: 12px; cursor: pointer; font-weight: 600;
  }}
  .btn:hover {{ background: #334155; }}
  .btn.active {{ background: #0284C7; border-color: #38BDF8; color: #FFFFFF; }}
  .map-controls {{
    position: absolute; bottom: 18px; left: 14px; z-index: 20;
    display: flex; flex-direction: column; gap: 4px;
    background: rgba(15, 23, 42, 0.92); border: 1px solid #334155; border-radius: 8px; padding: 6px;
  }}
  .map-controls button {{
    width: 34px; height: 32px; background: #1E293B; color: #F8FAFC; border: 1px solid #475569;
    border-radius: 6px; font-size: 16px; cursor: pointer; font-weight: bold;
  }}
  .map-controls button:hover {{ background: #334155; }}
  #inspector {{
    position: absolute; top: 12px; right: 12px; width: 350px; max-height: 676px; z-index: 25;
    background: rgba(15, 23, 42, 0.96); border: 1px solid #334155; border-radius: 10px;
    padding: 14px; overflow-y: auto; display: none; box-shadow: 0 12px 30px rgba(0,0,0,0.45);
  }}
  #inspector h3 {{ margin: 0 0 6px 0; font-size: 14px; color: #F8FAFC; word-break: break-all; }}
  .badge {{
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px;
    font-weight: 700; margin-bottom: 8px; background: #1E293B; border: 1px solid #475569;
  }}
  .sec-title {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: #94A3B8; margin: 10px 0 4px 0; }}
  .conn-item {{
    background: #1E293B; border-left: 3px solid #38BDF8; padding: 6px 8px; border-radius: 4px;
    margin-bottom: 5px; font-size: 12px; cursor: pointer;
  }}
  .conn-item.weak {{ border-left-color: #64748B; opacity: 0.9; }}
  .conn-item:hover {{ background: #263549; }}
  .close-btn {{ float: right; background: transparent; border: none; color: #94A3B8; font-size: 16px; cursor: pointer; }}
  .status-bar {{
    position: absolute; bottom: 18px; left: 68px; z-index: 15; font-size: 11px; color: #94A3B8;
    background: rgba(15, 23, 42, 0.85); padding: 4px 10px; border-radius: 6px; border: 1px solid #1E293B;
  }}
</style>
</head>
<body>
<div id="wrap">
  <div class="hud-top">
    <input id="search-box" list="node-list" placeholder="Search domain, IP, UPI, phone, tracker..." />
    <datalist id="node-list"></datalist>
    <button class="btn" id="btn-search">Find & Highlight</button>
    <button class="btn active" id="btn-pan">Pan Map</button>
    <button class="btn" id="btn-drag">Drag Nodes</button>
    <button class="btn active" id="btn-labels">Labels: On</button>
    <button class="btn" id="btn-reset">Reset Graph</button>
  </div>

  <div id="graph-host">{plotly_div}</div>

  <div class="map-controls" title="Google Maps-style navigation">
    <button id="zoom-in" title="Zoom In">+</button>
    <button id="zoom-out" title="Zoom Out">&minus;</button>
    <button id="zoom-fit" title="Reset Zoom / Fit">&#8982;</button>
  </div>

  <div class="status-bar" id="status-bar">Scroll to zoom · Drag to pan · Click node for details · Switch to "Drag Nodes" to reposition</div>

  <div id="inspector">
    <button class="close-btn" id="insp-close">&times;</button>
    <div id="insp-body"></div>
  </div>
</div>

<script>
(function() {{
  const DATA = {payload_json};
  const gd = document.getElementById("scam-plotly-graph");
  const insp = document.getElementById("inspector");
  const inspBody = document.getElementById("insp-body");
  const statusBar = document.getElementById("status-bar");
  const dl = document.getElementById("node-list");

  const origPos = JSON.parse(JSON.stringify(DATA.positions));
  let currPos = JSON.parse(JSON.stringify(DATA.positions));
  let labelsOn = true;
  let dragModeNodes = false;
  let draggingNode = null;

  // Populate search datalist
  Object.values(DATA.nodes).sort((a,b) => a.label.localeCompare(b.label)).forEach(n => {{
    const opt = document.createElement("option");
    opt.value = n.label;
    dl.appendChild(opt);
  }});

  function esc(s) {{
    return String(s || "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[c]));
  }}

  function openInspector(nid) {{
    const n = DATA.nodes[nid];
    if (!n) return;
    const style = DATA.styles[n.kind] || {{label: n.kind, color: "#38BDF8"}};
    let html = `<span class="badge" style="color:${{style.color}};border-color:${{style.color}}">${{esc(style.label)}}</span>`;
    html += `<h3>${{esc(n.label)}}</h3>`;
    if (n.confidence !== undefined && n.confidence !== null) {{
      html += `<div style="font-size:12px;color:#CBD5E1;margin-bottom:4px"><b>Confidence:</b> ${{Math.round(n.confidence*100)}}%` +
              (n.hops !== undefined && n.hops !== null ? ` · <b>Hops:</b> ${{n.hops}}` : "") + `</div>`;
    }}
    if (n.status) {{
      html += `<div style="font-size:12px;color:#CBD5E1;margin-bottom:4px"><b>Status:</b> ${{esc(n.status)}} (${{esc(n.first_seen)}} &rarr; ${{esc(n.last_seen)}})</div>`;
    }}
    if (n.why) {{
      html += `<div style="font-size:12px;color:#94A3B8;margin-bottom:8px">${{esc(n.why)}}</div>`;
    }}
    if (n.indicators) {{
      const ind = n.indicators;
      const lines = [];
      if (ind.ips && ind.ips.length) lines.push(`<b>IPs:</b> ${{esc(ind.ips.join(", "))}}`);
      if (ind.upis && ind.upis.length) lines.push(`<b>UPIs:</b> ${{esc(ind.upis.join(", "))}}`);
      if (ind.phones && ind.phones.length) lines.push(`<b>Phones:</b> ${{esc(ind.phones.join(", "))}}`);
      if (ind.trackers && ind.trackers.length) lines.push(`<b>Trackers:</b> ${{esc(ind.trackers.join(", "))}}`);
      if (ind.certs && ind.certs.length) lines.push(`<b>Certs:</b> ${{esc(ind.certs.join(", "))}}`);
      if (ind.channels && ind.channels.length) lines.push(`<b>Channels:</b> ${{esc(ind.channels.join(", "))}}`);
      if (ind.kit) lines.push(`<b>Kit:</b> ${{esc(ind.kit)}}`);
      if (ind.favicon) lines.push(`<b>Favicon:</b> ${{esc(ind.favicon)}}`);
      if (ind.nameservers && ind.nameservers.length) lines.push(`<b>NS:</b> ${{esc(ind.nameservers.join(", "))}}`);
      if (lines.length) {{
        html += `<div class="sec-title">Node Attributes</div><div style="font-size:12px;line-height:1.5">${{lines.join("<br>")}}</div>`;
      }}
    }}
    html += `<div class="sec-title">Connected Indicators (${{(n.connections || []).length}})</div>`;
    if (n.connections && n.connections.length) {{
      n.connections.forEach(c => {{
        html += `<div class="conn-item" data-focus="${{esc(c.target_id)}}">
          <div><b>${{esc(c.type.toUpperCase())}}:</b> ${{esc(c.target)}} (${{Math.round((c.confidence||0)*100)}}%)</div>
          <div style="color:#94A3B8;font-size:11px">${{esc(c.reason)}}</div>
        </div>`;
      }});
    }} else {{
      html += `<div style="font-size:12px;color:#64748B">None</div>`;
    }}
    if (n.weak_connections && n.weak_connections.length) {{
      html += `<div class="sec-title">Weak / Decoy Overlaps (Not Linked: ${{n.weak_connections.length}})</div>`;
      n.weak_connections.forEach(c => {{
        html += `<div class="conn-item weak" data-focus="${{esc(c.target_id)}}">
          <div><b>${{esc(c.type.toUpperCase())}}:</b> ${{esc(c.target)}} (${{Math.round((c.confidence||0)*100)}}%)</div>
          <div style="color:#94A3B8;font-size:11px">${{esc(c.reason)}}</div>
        </div>`;
      }});
    }}
    inspBody.innerHTML = html;
    insp.style.display = "block";
    inspBody.querySelectorAll("[data-focus]").forEach(el => {{
      el.addEventListener("click", () => focusNode(el.getAttribute("data-focus")));
    }});
  }}

  function highlightNeighborhood(centerId) {{
    const nbrs = new Set([centerId]);
    DATA.edges.forEach(e => {{
      if (e.source === centerId) nbrs.add(e.target);
      if (e.target === centerId) nbrs.add(e.source);
    }});
    gd.data.forEach((tr, ti) => {{
      if (tr.meta && tr.meta.trace_role === "node" && tr.customdata) {{
        const opacities = tr.customdata.map(nid => nbrs.has(nid) ? 1.0 : 0.18);
        const sizes = tr.customdata.map(nid => {{
          const base = (DATA.styles[tr.meta.node_kind] || {{size:16}}).size;
          return nid === centerId ? base + 8 : (nbrs.has(nid) ? base + 2 : base - 2);
        }});
        Plotly.restyle(gd, {{"marker.opacity": [opacities], "marker.size": [sizes]}}, [ti]);
      }}
    }});
  }}

  function focusNode(nid) {{
    if (!DATA.nodes[nid] || !currPos[nid]) return;
    const [cx, cy] = currPos[nid];
    highlightNeighborhood(nid);
    openInspector(nid);
    Plotly.relayout(gd, {{
      "xaxis.range": [cx - 0.85, cx + 0.85],
      "yaxis.range": [cy - 0.65, cy + 0.65],
    }});
  }}

  function redrawPositions() {{
    const edgeIdx = {{}};
    gd.data.forEach((tr, ti) => {{
      if (tr.meta && tr.meta.trace_role === "edge") {{
        const ekind = tr.meta.edge_kind;
        const ex = [], ey = [];
        DATA.edges.forEach(ed => {{
          if (ed.kind !== ekind) return;
          const p0 = currPos[ed.source], p1 = currPos[ed.target];
          if (p0 && p1) {{
            ex.push(p0[0], p1[0], null);
            ey.push(p0[1], p1[1], null);
          }}
        }});
        Plotly.restyle(gd, {{x: [ex], y: [ey]}}, [ti]);
      }} else if (tr.meta && tr.meta.trace_role === "node" && tr.customdata) {{
        const nx = [], ny = [];
        tr.customdata.forEach(nid => {{
          const p = currPos[nid] || [0, 0];
          nx.push(p[0]); ny.push(p[1]);
        }});
        Plotly.restyle(gd, {{x: [nx], y: [ny]}}, [ti]);
      }}
    }});
  }}

  function zoomFactor(factor) {{
    const xr = gd.layout.xaxis.range || [-2, 2];
    const yr = gd.layout.yaxis.range || [-2, 2];
    const cx = (xr[0] + xr[1]) / 2, cy = (yr[0] + yr[1]) / 2;
    const hw = (xr[1] - xr[0]) * factor / 2, hh = (yr[1] - yr[0]) * factor / 2;
    Plotly.relayout(gd, {{"xaxis.range": [cx - hw, cx + hw], "yaxis.range": [cy - hh, cy + hh]}});
  }}

  gd.on("plotly_click", ev => {{
    if (!ev || !ev.points || !ev.points.length) return;
    const pt = ev.points[0];
    if (pt.customdata) {{
      highlightNeighborhood(pt.customdata);
      openInspector(pt.customdata);
    }}
  }});

  // Node repositioning when "Drag Nodes" mode is active
  const plotHost = gd;
  plotHost.addEventListener("mousedown", e => {{
    if (!dragModeNodes) return;
    const rect = gd.getBoundingClientRect();
    const xa = gd._fullLayout.xaxis, ya = gd._fullLayout.yaxis;
    if (!xa || !ya) return;
    const px = e.clientX - rect.left - xa._offset;
    const py = e.clientY - rect.top - ya._offset;
    const dx = xa.p2c(px), dy = ya.p2c(py);
    let best = null, bestD = 0.25;
    Object.entries(currPos).forEach(([nid, p]) => {{
      const d = Math.hypot(p[0] - dx, p[1] - dy);
      if (d < bestD) {{ bestD = d; best = nid; }}
    }});
    if (best) {{
      draggingNode = best;
      e.stopPropagation();
    }}
  }}, true);

  window.addEventListener("mousemove", e => {{
    if (!draggingNode || !dragModeNodes) return;
    const rect = gd.getBoundingClientRect();
    const xa = gd._fullLayout.xaxis, ya = gd._fullLayout.yaxis;
    const px = e.clientX - rect.left - xa._offset;
    const py = e.clientY - rect.top - ya._offset;
    currPos[draggingNode] = [xa.p2c(px), ya.p2c(py)];
    redrawPositions();
  }});

  window.addEventListener("mouseup", () => {{ draggingNode = null; }});

  document.getElementById("zoom-in").onclick = () => zoomFactor(0.7);
  document.getElementById("zoom-out").onclick = () => zoomFactor(1.4);
  document.getElementById("zoom-fit").onclick = () => Plotly.relayout(gd, {{"xaxis.autorange": true, "yaxis.autorange": true}});
  document.getElementById("insp-close").onclick = () => {{ insp.style.display = "none"; }};

  document.getElementById("btn-pan").onclick = () => {{
    dragModeNodes = false;
    document.getElementById("btn-pan").classList.add("active");
    document.getElementById("btn-drag").classList.remove("active");
    Plotly.relayout(gd, {{dragmode: "pan"}});
    statusBar.textContent = "Pan Map mode: drag background to pan, scroll wheel to zoom, click node to inspect";
  }};

  document.getElementById("btn-drag").onclick = () => {{
    dragModeNodes = true;
    document.getElementById("btn-drag").classList.add("active");
    document.getElementById("btn-pan").classList.remove("active");
    Plotly.relayout(gd, {{dragmode: false}});
    statusBar.textContent = "Drag Nodes mode: click and drag any node to reposition it smoothly";
  }};

  document.getElementById("btn-labels").onclick = () => {{
    labelsOn = !labelsOn;
    document.getElementById("btn-labels").textContent = labelsOn ? "Labels: On" : "Labels: Off";
    document.getElementById("btn-labels").classList.toggle("active", labelsOn);
    gd.data.forEach((tr, ti) => {{
      if (tr.meta && tr.meta.trace_role === "node") {{
        Plotly.restyle(gd, {{mode: labelsOn ? "markers+text" : "markers"}}, [ti]);
      }}
    }});
  }};

  document.getElementById("btn-reset").onclick = () => {{
    currPos = JSON.parse(JSON.stringify(origPos));
    redrawPositions();
    gd.data.forEach((tr, ti) => {{
      if (tr.meta && tr.meta.trace_role === "node" && tr.customdata) {{
        const base = (DATA.styles[tr.meta.node_kind] || {{size:16}}).size;
        Plotly.restyle(gd, {{"marker.opacity": [tr.customdata.map(() => 1.0)], "marker.size": [tr.customdata.map(() => base)]}}, [ti]);
      }}
    }});
    insp.style.display = "none";
    document.getElementById("search-box").value = "";
    Plotly.relayout(gd, {{"xaxis.autorange": true, "yaxis.autorange": true}});
  }};

  function runSearch() {{
    const q = (document.getElementById("search-box").value || "").trim().toLowerCase();
    if (!q) return;
    const match = Object.values(DATA.nodes).find(n => n.label.toLowerCase() === q) ||
                  Object.values(DATA.nodes).find(n => n.label.toLowerCase().includes(q));
    if (match) {{
      focusNode(match.id);
    }} else {{
      statusBar.textContent = `No node matching "${{q}}" in current graph.`;
    }}
  }}
  document.getElementById("btn-search").onclick = runSearch;
  document.getElementById("search-box").addEventListener("keydown", e => {{ if (e.key === "Enter") runSearch(); }});
}})();
</script>
</body>
</html>
"""


def write(world, graph, res, path, show_weak=True):
    """Write the interactive Plotly HTML explorer to disk."""
    html_str = build_html(world, graph, res, show_weak=show_weak)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html_str)
    return path
