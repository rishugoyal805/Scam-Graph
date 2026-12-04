"""Streamlit front-end for the upgraded Scam Graph Investigation Platform.
Run:  streamlit run app.py
Implements all 7 features:
  1. Decoy Detection Engine
  2. Interactive Scam Network Graph (NetworkX + Plotly + Google Maps-style navigation)
  3. Scam Campaign Timeline
  4. AI Investigation Assistant
  5. Scam Network Comparison
  6. Automated Takedown Email Drafts
  7. Live Data Ingestion
Fully offline on the generated synthetic world. No live lookups.
"""
import contextlib
import io
import json
import os
import sys

import plotly.express as px
import streamlit as st
import streamlit.components.v1 as components

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
DATA = os.path.join(ROOT, "world", "data")
OUT = os.path.join(ROOT, "out")

st.set_page_config(
    page_title="Scam Graph Investigation Platform",
    layout="wide",
    page_icon="🕵️",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
      .block-container { padding-top: 1.5rem; padding-bottom: 2rem; }
      div[data-testid="stMetric"] {
        background: rgba(30, 41, 59, 0.45);
        border: 1px solid rgba(148, 163, 184, 0.22);
        padding: 0.75rem 1rem;
        border-radius: 10px;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


def pct(c):
    return "%d%%" % round(c * 100)


@st.cache_resource(show_spinner="Loading the offline world...")
def boot():
    from engine.cluster import cluster
    from engine.loader import World
    from engine.pivot import Graph

    if not os.path.exists(os.path.join(DATA, "domains.json")):
        from world import generate
        generate.main()
    w = World(DATA)
    g = Graph(w)
    cl = cluster(w, g)
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "clusters.json"), "w", encoding="utf-8") as f:
        json.dump(cl, f)
    with open(os.path.join(DATA, "meta.json"), encoding="utf-8") as f:
        meta = json.load(f)
    return w, g, cl, meta


@st.cache_data(show_spinner=False)
def run_pivot(seed, th, _rev=0):
    w, g, _, _ = boot()
    return g.pivot(seed, th)


@st.cache_data(show_spinner=False)
def make_case(seed, th, _rev=0):
    from engine import casefile, takedown

    w, g, _, _ = boot()
    res = g.pivot(seed, th)
    case = casefile.build(w, res)
    if "error" in case:
        return case, None, "", res
    buf = io.BytesIO()
    casefile.write_pdf(case, buf)
    return case, buf.getvalue(), takedown.drafts(case), res


@st.cache_data(show_spinner=False)
def run_score(_rev=0):
    import score  # the only module that reads the labelled key

    with contextlib.redirect_stdout(io.StringIO()):
        return score.main()


w, g, cl, meta = boot()
data_rev = st.session_state.get("data_rev", 0)

st.title("🕵️ Scam Graph Investigation Platform")
st.caption(
    "Synthetic data only (.example domains, RFC 5737 IPs). Fully offline. Maps infrastructure, never people. "
    "Outputs are investigative leads labelled Likely impersonation (unverified), never a final verdict."
)

st.sidebar.header("Investigation Seed")
demo = meta["demo_seeds"]
choice = st.sidebar.selectbox("Demo seeds", ["(type my own)"] + ["%s: %s" % (k, v) for k, v in demo.items()], index=1)
typed = st.sidebar.text_input("Domain, UPI ID, phone, or tracker", value="")
seed = typed.strip() or (demo[choice.split(":", 1)[0]] if choice != "(type my own)" else "")
th = st.sidebar.slider("Minimum path confidence", 0.30, 0.90, 0.45, 0.05)

st.sidebar.divider()
st.sidebar.metric("Loaded Domains", len(w.recs))
st.sidebar.metric("Confirmed Links", g.nx_graph.number_of_edges())
st.sidebar.metric("Suppressed Weak Overlaps", g.weak_graph.number_of_edges())

if not seed:
    st.info("Pick a demo seed or type a domain, UPI ID or phone number in the sidebar.")
    st.stop()

res = run_pivot(seed, th, _rev=data_rev)

if not res["domains"]:
    st.warning("No linked domains for this seed. " + " ".join(res["notes"]))
    st.stop()

t_graph, t_decoy, t_timeline, t_assist, t_compare, t_case, t_ingest, t_score = st.tabs([
    "🕸️ Network Graph",
    "⚠️ Decoy Detection",
    "📅 Campaign Timeline",
    "🤖 AI Assistant",
    "⚖️ Compare Networks",
    "📄 Case File & Takedown",
    "📥 Live Ingestion",
    "📊 Evaluation",
])

# =====================================================================
# TAB 1: Interactive Scam Network Graph (Feature 2)
# =====================================================================
with t_graph:
    g_col1, g_col2 = st.columns([3, 1])
    g_col1.info("Assessment: Likely impersonation (unverified). Confidence values are explainable estimates.")
    show_weak = g_col2.toggle("Show weak / decoy links", value=True)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Linked domains", len(res["domains"]))
    c2.metric("Other indicators", len(res["indicators"]))
    c3.metric("Furthest step from seed", max(d["hops"] for d in res["domains"]))
    c4.metric("Time to compute", "%s ms" % res.get("elapsed_ms"))

    for f in res["flags"]:
        st.warning("%s: %s" % (f["domain"], f["note"]))

    from engine import explorer

    components.html(explorer.build_html(w, g, res, show_weak=show_weak), height=715, scrolling=False)
    st.caption(
        "Google Maps-style navigation: scroll wheel to zoom, drag background to pan, switch to 'Drag Nodes' to reposition "
        "individual nodes, search above to highlight & zoom to any indicator, and click any node to inspect all connected indicators."
    )

    with st.expander("Inspect Connected Indicators (Tabular View)"):
        node_choices = [d["domain"] for d in res["domains"]]
        sel_dom = st.selectbox("Select domain in current graph", node_choices, index=0)
        d_entry = next(d for d in res["domains"] if d["domain"] == sel_dom)
        rec = w.recs.get(sel_dom, {})
        st.write(
            f"**{sel_dom}** — Confidence: `{pct(d_entry['confidence'])}` | Hops: `{d_entry['hops']}` | "
            f"Active: `{rec.get('first_seen', '')}` → `{rec.get('last_seen', '')}` (`{rec.get('status', '')}`)"
        )
        if d_entry.get("path"):
            st.markdown("**Pivot Path from Seed:**")
            for step in d_entry["path"]:
                st.write(f"- `{step['from']}` → `{step['to']}` ({pct(step['edge_confidence'])}): {step['reason']}")
        conn_rows = []
        for nbr in sorted(g.nx_graph.neighbors(sel_dom)):
            ed = g.nx_graph[sel_dom][nbr]
            conn_rows.append({
                "Connected Domain": nbr,
                "Link Strength": "Confirmed",
                "Confidence": pct(ed["confidence"]),
                "Reason": ed["reason"],
            })
        for nbr in sorted(g.weak_graph.neighbors(sel_dom)):
            ed = g.weak_graph[sel_dom][nbr]
            conn_rows.append({
                "Connected Domain": nbr,
                "Link Strength": "Weak / Decoy (Not Linked)",
                "Confidence": pct(ed["confidence"]),
                "Reason": ed["reason"],
            })
        if conn_rows:
            st.dataframe(conn_rows, use_container_width=True, hide_index=True)

# =====================================================================
# TAB 2: Decoy Detection Engine (Feature 1)
# =====================================================================
with t_decoy:
    st.subheader("Decoy Detection — Shared Infrastructure Look-Alikes")
    st.caption(
        "Legitimate domains that share weak or diluted infrastructure (shared hosting IP, generic CDN cert, "
        "registrar/nameserver, or reassigned IP >14 days apart) with scam domains, deliberately NOT linked."
    )
    from engine.decoy import DecoyDetector

    dd = DecoyDetector(w, g)
    s = dd.decoy_summary()
    m1, m2, m3 = st.columns(3)
    m1.metric("Decoy domains detected", s["total_decoys"])
    m2.metric("Weak-infrastructure categories", len(s["by_category"]))
    m3.metric("Cross-campaign merges prevented", s["prevented_cross_campaign_merges"])

    if s["by_category"]:
        cat_df = [{"Category": k, "Domains": v} for k, v in s["by_category"].items()]
        fig_cat = px.bar(cat_df, x="Category", y="Domains", color="Category", template="plotly_dark", height=300)
        fig_cat.update_layout(showlegend=False, margin=dict(l=10, r=10, t=20, b=10))
        st.plotly_chart(fig_cat, use_container_width=True)

    decoys = dd.all_decoys()
    cats = ["All"] + sorted(s["by_category"].keys())
    cat_filter = st.selectbox("Filter by decoy category", cats, index=0)
    filtered_decoys = [d for d in decoys if cat_filter == "All" or d["category"] == cat_filter]

    if filtered_decoys:
        st.dataframe([{
            "Domain": d["domain"],
            "Category": d["category"],
            "Shared Infra": d["type"],
            "Value": d["value"],
            "Holders": d["degree"],
            "Confidence": pct(d["confidence"]),
            "Scam Neighbors": ", ".join(d["scam_neighbors"][:3]),
            "Why Not Linked": d["reason"][:170],
        } for d in filtered_decoys], use_container_width=True, hide_index=True)
    else:
        st.info("No decoy domains match the selected filter.")

    bridges = dd.cross_campaign_weak_links()
    if bridges:
        with st.expander(f"Prevented Cross-Campaign Weak Merges ({len(bridges)})"):
            st.dataframe([{
                "Domain A": b["domain_a"],
                "Domain B": b["domain_b"],
                "Weak Type": b["type"],
                "Value": b["value"],
                "Confidence": pct(b["confidence"]),
                "Reason": b["reason"],
            } for b in bridges[:30]], use_container_width=True, hide_index=True)

# =====================================================================
# TAB 3: Scam Campaign Timeline (Feature 3)
# =====================================================================
with t_timeline:
    st.subheader("Campaign Timeline — Chronological Infrastructure Evolution")
    st.caption("Tracks when domains, IPs, payment IDs, and fingerprints appear or become inactive per campaign.")
    from engine.cluster import cluster as do_cluster
    from engine.timeline import CampaignTimeline

    cl2 = do_cluster(w, g)
    tl = CampaignTimeline(w, cl2)
    summ = tl.summary()
    c1, c2, c3 = st.columns(3)
    c1.metric("Timeline events", summ["total_events"])
    c2.metric("Campaigns", summ["campaigns"])
    c3.metric("Date range", summ["date_range"])

    f1, f2 = st.columns(2)
    camp_opts = ["all"] + summ["campaign_ids"]
    sel = f1.selectbox("Filter by campaign", camp_opts, index=0)
    ev_filter = f2.selectbox("Event filter", ["All events", "Appearances only", "Deactivations only"], index=0)

    events = tl.events(None if sel == "all" else sel)
    if ev_filter == "Appearances only":
        events = [e for e in events if "appeared" in e["event"].lower()]
    elif ev_filter == "Deactivations only":
        events = [e for e in events if "inactive" in e["event"].lower()]

    if events:
        tl_fig = px.scatter(
            events,
            x="date",
            y="cluster",
            color="event",
            symbol="type",
            hover_data=["indicator", "domain", "status", "details"],
            template="plotly_dark",
            height=340,
            title="Infrastructure Activity & Deactivation Timeline",
        )
        tl_fig.update_traces(marker=dict(size=9))
        tl_fig.update_layout(margin=dict(l=10, r=10, t=40, b=10))
        st.plotly_chart(tl_fig, use_container_width=True)

        st.dataframe([{
            "Date": e["date"],
            "Cluster": e["cluster"],
            "Event": e["event"],
            "Indicator / Domain": e.get("indicator") or e.get("domain", ""),
            "Type": e["type"],
            "Status": e.get("status", ""),
            "Details": e.get("details", ""),
        } for e in events], use_container_width=True, hide_index=True)
        st.caption("%d event(s) shown." % len(events))
    else:
        st.info("No timeline events for the selected filter.")

# =====================================================================
# TAB 4: AI Investigation Assistant (Feature 4)
# =====================================================================
with t_assist:
    st.subheader("AI Investigation Assistant")
    st.caption(
        "Strictly grounded in the loaded dataset and current pivot evidence. "
        "Never performs live lookups, never profiles people, and never hallucinates."
    )
    from engine.assistant import InvestigationAssistant

    asst = InvestigationAssistant(w, g, res)

    sample_doms = [d["domain"] for d in res["domains"][:3]]
    q_cols = st.columns(3)
    preset_q = None
    if q_cols[0].button("Summarize this investigation", use_container_width=True):
        preset_q = "Summarize this investigation"
    if q_cols[1].button("What weak evidence was found?", use_container_width=True):
        preset_q = "What weak evidence was found?"
    if len(sample_doms) >= 2 and q_cols[2].button(f"Why are top 2 domains connected?", use_container_width=True):
        preset_q = f"Why are {sample_doms[0]} and {sample_doms[-1]} connected?"

    if "assistant_history" not in st.session_state:
        st.session_state["assistant_history"] = []

    typed_q = st.text_input(
        "Ask a question about this investigation",
        placeholder="e.g. 'Why are domainA and domainB connected?' or 'Summarize campaigns'",
    )
    ask_clicked = st.button("Ask Assistant", type="primary")
    active_q = preset_q or (typed_q.strip() if ask_clicked and typed_q.strip() else None)

    if active_q:
        out = asst.answer(active_q)
        st.session_state["assistant_history"].insert(0, {
            "q": active_q,
            "a": out["answer"],
            "sources": out.get("sources", []),
        })

    if st.session_state["assistant_history"]:
        for item in st.session_state["assistant_history"][:6]:
            with st.container(border=True):
                st.markdown(f"**Q:** {item['q']}")
                st.markdown(item["a"])
                if item["sources"]:
                    st.caption("Grounded sources: " + ", ".join(item["sources"][:10]))
    else:
        st.info(
            "Ask a question above or click one of the quick prompts. Example: "
            "'Why are X and Y connected?', 'Why is X linked?', 'Summarize this investigation', or 'What weak evidence was found?'."
        )

# =====================================================================
# TAB 5: Scam Network Comparison (Feature 5)
# =====================================================================
with t_compare:
    st.subheader("Scam Network Comparison")
    st.caption(
        "Select two suspicious domains to identify shared fingerprints, infrastructure, payment identifiers, "
        "common connections, and differences."
    )
    all_domains = sorted(w.recs.keys())
    default_b = next((d["domain"] for d in res["domains"] if d["domain"] != res["domains"][0]["domain"]), all_domains[min(1, len(all_domains) - 1)])
    idx_a = all_domains.index(res["domains"][0]["domain"]) if res["domains"][0]["domain"] in all_domains else 0
    idx_b = all_domains.index(default_b) if default_b in all_domains else min(1, len(all_domains) - 1)

    c1, c2 = st.columns(2)
    da = c1.selectbox("Domain A", all_domains, index=idx_a)
    db = c2.selectbox("Domain B", all_domains, index=idx_b)

    from engine.compare import NetworkComparator

    cmp = NetworkComparator(w, g).compare(da, db)
    if "error" in cmp:
        st.error(cmp["error"])
    else:
        st.info(cmp["summary"])
        if cmp["direct_link"]:
            dl = cmp["direct_link"]
            if dl.get("corroborated"):
                st.success(f"Direct confirmed link: {pct(dl['confidence'])} — {dl['reason']}")
            else:
                st.warning(f"Weak/uncorroborated overlap only: {pct(dl['confidence'])} — {dl['reason']}")
        elif cmp["path_between"]:
            st.success("Multi-hop confirmed path: " + " → ".join(cmp["path_between"]))

        if cmp["common_neighbors"]:
            st.write(f"**Common confirmed neighbors ({len(cmp['common_neighbors'])}):** " + ", ".join(cmp["common_neighbors"][:12]))

        st.markdown("### Shared Strong Fingerprints (UPI / phone / tracker / channel / cert)")
        if cmp["strong_shared"]:
            rows = [
                {"Type": s["type"], "Value": v["value"], "Holders": v["degree"], "Confidence": pct(v["confidence"])}
                for s in cmp["strong_shared"] for v in s["values"]
            ]
            st.dataframe(rows, use_container_width=True, hide_index=True)
        else:
            st.write("None.")

        st.markdown("### Shared Weak / Uncorroborated Infrastructure")
        if cmp["weak_shared"]:
            rows = [
                {"Type": s["type"], "Value": v["value"], "Holders": v["degree"], "Confidence": pct(v["confidence"])}
                for s in cmp["weak_shared"] for v in s["values"]
            ]
            st.dataframe(rows, use_container_width=True, hide_index=True)
            st.caption("Weak overlaps alone are NOT used to link domains.")
        else:
            st.write("None.")

        cA, cB = st.columns(2)
        with cA:
            st.markdown("### Only in `%s`" % da)
            for s in cmp["only_a"]:
                st.write("**%s:** %s" % (s["type"], ", ".join(s["values"][:8])))
        with cB:
            st.markdown("### Only in `%s`" % db)
            for s in cmp["only_b"]:
                st.write("**%s:** %s" % (s["type"], ", ".join(s["values"][:8])))

# =====================================================================
# TAB 6: Case File & Automated Takedown Drafts (Feature 6)
# =====================================================================
with t_case:
    st.subheader("Case File — %s" % res.get("seed_value", ""))
    case, pdf, drafts, _ = make_case(seed, th, _rev=data_rev)
    if "error" in case:
        st.warning(case["error"])
    else:
        st.error("Assessment: %s" % case["verdict"])
        for part in case["summary"].split("\n\n"):
            st.write(part)

        st.subheader("Who Should Act on What")
        for a in case["actions"]:
            st.markdown("**%s**" % a["agency"])
            st.write(a["action"])
            st.code("\n".join(a["targets"]), language=None)
        st.info(case["how_to_report"])

        st.subheader("Case Timeline")
        st.dataframe(case["timeline"], use_container_width=True, hide_index=True)

        st.subheader("Indicators with Evidence")
        st.dataframe([{
            "Indicator": r["indicator"],
            "Type": r["type"],
            "Confidence": pct(r["confidence"]),
            "Hops": r["hops"],
            "Evidence": r["evidence"],
        } for r in case["indicators"]], use_container_width=True, hide_index=True)

        st.subheader("Automated Takedown Email Drafts (DRAFT ONLY — Never Sent Automatically)")
        st.text_area("Review & copy email drafts", value=drafts, height=340)

        d1, d2, d3 = st.columns(3)
        d1.download_button("Download PDF", pdf, file_name=case["case_id"] + ".pdf", mime="application/pdf")
        d2.download_button("Download JSON", json.dumps(case, indent=1), file_name=case["case_id"] + ".json", mime="application/json")
        d3.download_button("Download Drafts (.md)", drafts, file_name=case["case_id"] + "_drafts.md", mime="text/markdown")

        st.divider()
        st.subheader("Send PDF Case Report via Gmail SMTP")
        from services.email_service import load_smtp_config, send_case_report_email, verify_smtp_connection

        smtp_cfg = load_smtp_config()
        mode_lbl = "SSL" if smtp_cfg["use_ssl"] else "STARTTLS"
        st.caption(
            f"Configured sender: `{smtp_cfg['user'] or '(not set)'}` via `{smtp_cfg['host']}:{smtp_cfg['port']}` "
            f"({mode_lbl}). Emails are sent ONLY when you click Send."
        )

        recip = st.text_input(
            "Recipient email address",
            placeholder="analyst@example.com",
            key=f"email_recip_{case['case_id']}",
        )
        subj = st.text_input(
            "Email subject",
            value=f"[{case['case_id']}] Scam Graph Case Report — {case['verdict']}",
            key=f"email_subj_{case['case_id']}",
        )
        body_default = (
            f"Attached is the PDF case report for {case['case_id']} "
            f"(seed: {case.get('seed_type')} = {case.get('seed_value')}).\n\n"
            f"{case['summary']}\n\n"
            f"Attachment: {case['case_id']}.pdf"
        )
        msg_body = st.text_area(
            "Email body",
            value=body_default,
            height=150,
            key=f"email_body_{case['case_id']}",
        )

        eb1, eb2 = st.columns([1, 2])
        if eb1.button("Verify SMTP Connection", key=f"verify_smtp_{case['case_id']}"):
            with st.spinner("Checking Gmail SMTP STARTTLS authentication..."):
                v_res = verify_smtp_connection()
            if v_res["ok"]:
                st.success(v_res["message"])
            else:
                st.error(v_res["error"])

        if eb2.button("Send PDF Case Report", type="primary", key=f"send_pdf_{case['case_id']}"):
            if not recip.strip():
                st.error("Please enter a valid recipient email address before sending.")
            else:
                with st.spinner("Sending PDF case report via Gmail SMTP..."):
                    s_res = send_case_report_email(
                        recipient_email=recip.strip(),
                        subject=subj,
                        body=msg_body,
                        pdf_bytes=pdf,
                        pdf_filename=f"{case['case_id']}.pdf",
                    )
                if s_res["ok"]:
                    st.success(s_res["message"])
                else:
                    st.error(s_res["error"])

# =====================================================================
# TAB 7: Live Data Ingestion (Feature 7)
# =====================================================================
with t_ingest:
    st.subheader("Live Data Ingestion (JSON / CSV)")
    st.caption(
        "Upload new indicator records in JSON or CSV format. Records are validated, merged into the live "
        "World and NetworkX Graph immediately, and update all visualizations without rebuilding the app."
    )

    sample_json = json.dumps([{
        "domain": "new-echallan-test.example",
        "ips": ["192.0.2.210"],
        "trackers": [res["indicators"][0]["value"]] if res["indicators"] else ["TRK-TEST-001"],
        "upis": ["new.scam@fakeupi"],
        "phones": ["000-9999-1234"],
        "first_seen": "2026-03-29",
        "last_seen": "2026-04-01",
        "status": "active",
        "title": "New Live-Ingested Domain",
    }], indent=2)
    sample_csv = (
        "domain,ips,trackers,upis,phones,first_seen,last_seen,status,title\n"
        "csv-ingest-01.example,192.0.2.211,TRK-CSV-01,csv.pay@fakeupi,000-9888-1122,2026-03-29,2026-04-01,active,CSV Test Domain\n"
    )
    sc1, sc2 = st.columns(2)
    sc1.download_button("Download Sample JSON", sample_json, file_name="sample_ingest.json", mime="application/json")
    sc2.download_button("Download Sample CSV", sample_csv, file_name="sample_ingest.csv", mime="text/csv")

    uploaded = st.file_uploader("Upload JSON or CSV indicator file", type=["json", "csv"])
    persist_disk = st.checkbox("Persist ingested records to world/data/domains_ingested_*.json", value=True)

    if uploaded is not None:
        if st.button("Validate & Ingest into Live Graph", type="primary"):
            from engine.ingest import LiveIngestor

            ing = LiveIngestor(w, g, DATA)
            result = ing.ingest_uploaded_file(uploaded, save=persist_disk)
            st.session_state["last_ingest"] = result
            if result["added"] or result["updated"]:
                st.session_state["data_rev"] = data_rev + 1
                st.cache_data.clear()
                st.rerun()

    if "last_ingest" in st.session_state:
        ir = st.session_state["last_ingest"]
        ic1, ic2, ic3, ic4 = st.columns(4)
        ic1.metric("Added", ir["added"])
        ic2.metric("Updated", ir["updated"])
        ic3.metric("Skipped", ir["skipped"])
        ic4.metric("Total Domains", ir["total_domains"])
        if ir.get("ingested_domains"):
            st.success("Ingested domains: " + ", ".join(ir["ingested_domains"][:20]))
        if ir.get("warnings"):
            for wn in ir["warnings"][:10]:
                st.warning(wn)
        if ir.get("errors"):
            for er in ir["errors"][:10]:
                st.error(er)

# =====================================================================
# TAB 8: Evaluation (B-cubed Score)
# =====================================================================
with t_score:
    st.subheader("Pivot & Clustering Evaluation (B-Cubed)")
    st.caption("Evaluated against answer_key/answer_key.json (only score.py reads the labelled answer key).")
    sc = run_score(_rev=data_rev)
    e1, e2, e3, e4 = st.columns(4)
    e1.metric("All Indicators F1", f"{sc['all_indicators']['f1']:.4f}")
    e2.metric("Campaign Only F1", f"{sc['campaign_indicators_only']['f1']:.4f}")
    e3.metric("Total Evaluated", sc["all_indicators"]["n"])
    e4.metric("Decoys Wrongly Clustered", len(sc["decoys_wrongly_clustered"]))

    st.markdown("### Per-Campaign Breakdown")
    st.dataframe([
        {"Campaign": cid, "Precision": m["p"], "Recall": m["r"], "F1": m["f1"], "Domains": m["n"]}
        for cid, m in sc["per_campaign"].items()
    ], use_container_width=True, hide_index=True)

    if sc["decoys_wrongly_clustered"]:
        st.error("Decoys wrongly clustered:")
        st.json(sc["decoys_wrongly_clustered"])
    else:
        st.success("Zero decoys wrongly clustered across all campaigns.")
