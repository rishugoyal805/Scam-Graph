#!/usr/bin/env python3
"""Usage:
  python run.py all                    build world, cluster, score, case file for demo seeds
  python run.py generate
  python run.py pivot <seed> [--threshold 0.45] [--json]
  python run.py check <seed>           report whether a domain/indicator looks like a scam
  python run.py cluster
  python run.py score
  python run.py casefile <seed>
  python run.py decoys                 list shared-infrastructure decoy (legit look-alike) domains
  python run.py timeline [campaign]    show scam infrastructure timeline
  python run.py compare <a> <b>        compare two domains' shared fingerprints
  python run.py assistant "<question>" ask the AI investigation assistant
  python run.py ingest <file.json|csv> upload and validate new indicator records
"""
import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
DATA = os.path.join(ROOT, "world", "data")
OUT = os.path.join(ROOT, "out")


def gen():
    from world import generate
    generate.main()


def load():
    from engine.loader import World
    from engine.pivot import Graph
    if not os.path.exists(os.path.join(DATA, "domains.json")):
        gen()
    t = time.perf_counter()
    w = World(DATA)
    g = Graph(w)
    return w, g, round((time.perf_counter() - t) * 1000)


def show(res):
    print("Seed: %s %s | threshold %.2f | %d domains, %d indicators | %s ms"
          % (res["seed_type"], res["seed_value"], res["threshold"], len(res["domains"]),
             len(res["indicators"]), res.get("elapsed_ms")))
    for n in res["notes"]:
        print("  NOTE:", n)
    for d in res["domains"]:
        why = d["path"][-1]["reason"] if d["path"] else "seed"
        print("  %.2f  hops=%d  %-38s %s" % (d["confidence"], d["hops"], d["domain"], why[:105]))
    for i in res["indicators"]:
        print("  %.2f  %-9s %s (on %d domains)" % (i["confidence"], i["type"], i["value"], len(i["found_on"])))
    for f in res["flags"]:
        print("  FLAG:", f["domain"], "-", f["note"])
    for n in res["not_used"][:5]:
        print("  NOT USED:", n["reason"])


def do_cluster(w, g):
    from engine.cluster import cluster
    res = cluster(w, g)
    os.makedirs(OUT, exist_ok=True)
    json.dump(res, open(os.path.join(OUT, "clusters.json"), "w"), indent=1)
    print("\nCampaign clusters found: %d" % len(res["clusters"]))
    for c in res["clusters"]:
        print("  %s  %-20s %3d domains  active %s to %s  new domain every %s days"
              % (c["cluster"], c["suspected_type"], c["domains"], c["active_from"], c["active_to"],
                 c["avg_days_between_new_domains"]))
    return res


def do_casefile(seed, th, w, g, email_to=None):
    from engine import casefile, explorer, takedown
    res = g.pivot(seed, th)
    case = casefile.build(w, res)
    if "error" in case:
        print(case["error"])
        return 1
    os.makedirs(OUT, exist_ok=True)
    cid = case["case_id"]
    pdf_path = os.path.join(OUT, cid + ".pdf")
    json.dump(case, open(os.path.join(OUT, cid + ".json"), "w"), indent=1)
    casefile.write_pdf(case, pdf_path)
    open(os.path.join(OUT, cid + "_takedown_drafts.md"), "w", encoding="utf-8").write(takedown.drafts(case))
    explorer.write(w, g, res, os.path.join(OUT, cid + "_graph.html"))
    print("\nCase file written to out/%s (.json, .pdf, _graph.html, _takedown_drafts.md)" % cid)
    print(case["summary"])
    if email_to:
        from services.email_service import send_case_report_email
        s_res = send_case_report_email(
            recipient_email=email_to,
            subject=f"[{cid}] Scam Graph Case Report — {case['verdict']}",
            body=f"Attached is the PDF case report for {cid}.\n\n{case['summary']}",
            pdf_path=pdf_path,
        )
        if s_res["ok"]:
            print("EMAIL SENT:", s_res["message"])
        else:
            print("EMAIL ERROR:", s_res["error"])
            return 1
    return 0


def do_check(w, seed):
    """Print whether a domain/indicator looks like a scam based on the loaded world data."""
    res = w.lookup(seed)
    if not res["found"]:
        print("NOT FOUND: %s is not present in the loaded world data." % seed)
        return 1
    scam = res["scam"]
    if scam is True:
        verdict = "SCAM"
    elif scam is False:
        verdict = "NOT A SCAM (per dataset.csv label)"
    else:
        verdict = "UNKNOWN (no label column in the data)"
    print("Seed: %s" % seed)
    print("Kind: %s | Value: %s" % (res["kind"], res["value"]))
    print("Verdict: %s" % verdict)
    print("Label: %s" % (res["label"] if res["label"] is not None else "(none)"))
    print("Appears on %d domain(s): %s" % (len(res["domains"]), ", ".join(res["domains"][:8])))
    return 0


def do_decoys(w, g):
    from engine.decoy import DecoyDetector
    dd = DecoyDetector(w, g)
    s = dd.decoy_summary()
    print("Decoy (shared-infrastructure look-alike) domains: %d" % s["total_decoys"])
    print("By type:", dict(s["by_type"]))
    for d in dd.all_decoys()[:25]:
        print("  %-40s conf=%.2f  %s  -> scam neighbors: %s"
              % (d["domain"], d["confidence"], d["type"], ", ".join(d["scam_neighbors"][:3])))
    return 0


def do_timeline(w, g, campaign=None):
    from engine.cluster import cluster
    from engine.timeline import CampaignTimeline
    cl = cluster(w, g)
    tl = CampaignTimeline(w, cl)
    summ = tl.summary()
    print("Timeline: %d events across %d campaign(s). Range: %s" % (summ["total_events"], summ["campaigns"], summ["date_range"]))
    for c in tl.campaigns():
        print("  %-8s domains=%4d  first=%s  last=%s  events=%d"
              % (c["cluster"], c["domains"], c["first_seen"], c["last_seen"], c["event_count"]))
    events = tl.events(campaign if campaign and campaign != "all" else None)
    for e in events[:40]:
        print("  %-10s %-12s %-30s %s" % (e["cluster"], e["date"], e["event"], e.get("indicator", e.get("domain", ""))))
    if len(events) > 40:
        print("  ... (%d more events)" % (len(events) - 40))
    return 0


def do_compare(w, g, a, b):
    from engine.compare import NetworkComparator
    if not a or not b:
        print("compare requires two domains: python run.py compare <a> <b>")
        return 1
    cmp = NetworkComparator(w, g).compare(a, b)
    if "error" in cmp:
        print(cmp["error"])
        return 1
    print(cmp["summary"])
    print("\nDirect link:", cmp["direct_link"])
    print("\nShared strong fingerprints:")
    for s in cmp["strong_shared"]:
        print("  %s:" % s["type"])
        for v in s["values"]:
            print("    %-40s degree=%d" % (v["value"], v["degree"]))
    print("\nShared weak infrastructure:")
    for s in cmp["weak_shared"]:
        print("  %s:" % s["type"])
        for v in s["values"]:
            print("    %-40s degree=%d" % (v["value"], v["degree"]))
    print("\nOnly in %s:" % a)
    for s in cmp["only_a"]:
        print("  %s: %s" % (s["type"], ", ".join(s["values"][:6])))
    print("\nOnly in %s:" % b)
    for s in cmp["only_b"]:
        print("  %s: %s" % (s["type"], ", ".join(s["values"][:6])))
    return 0


def do_assistant(w, g, question):
    from engine.assistant import InvestigationAssistant
    seed = None
    for tok in (question or "").split():
        clean = tok.strip(".,?!;:\"'()[]")
        lk = w.lookup(clean)
        if lk["found"]:
            seed = lk["domains"][0]
            break
    if not seed:
        meta_path = os.path.join(DATA, "meta.json")
        if os.path.exists(meta_path):
            seed = json.load(open(meta_path, encoding="utf-8")).get("demo_seeds", {}).get("domain")
    res = g.pivot(seed, 0.45) if seed else {"domains": [], "indicators": [], "flags": [], "not_used": [], "seed_value": ""}
    asst = InvestigationAssistant(w, g, res)
    out = asst.answer(question)
    print(out["answer"])
    if out.get("sources"):
        print("\nSources:", ", ".join(out["sources"][:8]))
    return 0


def do_ingest(w, g, path):
    from engine.ingest import LiveIngestor
    if not path:
        print("ingest requires a file: python run.py ingest <file.json|csv>")
        return 1
    if not os.path.exists(path):
        print("File not found: %s" % path)
        return 1
    ing = LiveIngestor(w, g, DATA)
    with open(path, encoding="utf-8") as f:
        raw = f.read()
    name = os.path.basename(path).lower()
    class F:
        name = name
        def read(self):
            return raw.encode()
    result = ing.ingest_uploaded_file(F(), save=True)
    print("Ingest result: added=%d updated=%d skipped=%d total_domains=%d"
          % (result["added"], result["updated"], result["skipped"], result["total_domains"]))
    if result["warnings"]:
        print("Warnings:")
        for wn in result["warnings"][:10]:
            print("  ", wn)
    if result["errors"]:
        print("Errors:", result["errors"])
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["all", "generate", "pivot", "check", "cluster", "score", "casefile", "decoys", "timeline", "compare", "assistant", "ingest"])
    ap.add_argument("seed", nargs="?")
    ap.add_argument("seed2", nargs="?")
    ap.add_argument("question", nargs="?")
    ap.add_argument("file", nargs="?")
    ap.add_argument("--threshold", type=float, default=0.45)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--email", help="Optional recipient email to send the generated PDF casefile")
    a = ap.parse_args()
    if a.cmd == "generate":
        gen()
    elif a.cmd == "score":
        import score
        score.main()
    elif a.cmd == "cluster":
        w, g, _ = load()
        do_cluster(w, g)
    elif a.cmd in ("pivot", "casefile"):
        if not a.seed:
            ap.error("a seed (domain, UPI ID or phone number) is required")
        w, g, _ = load()
        if a.cmd == "pivot":
            res = g.pivot(a.seed, a.threshold)
            print(json.dumps(res, indent=1) if a.json else "", end="")
            if not a.json:
                show(res)
        else:
            return do_casefile(a.seed, a.threshold, w, g, email_to=a.email)
    elif a.cmd == "check":
        if not a.seed:
            ap.error("a seed (domain, UPI ID or phone number) is required")
        w, g, _ = load()
        return do_check(w, a.seed)
    elif a.cmd == "decoys":
        w, g, _ = load()
        return do_decoys(w, g)
    elif a.cmd == "timeline":
        w, g, _ = load()
        return do_timeline(w, g, a.seed)
    elif a.cmd == "compare":
        if not a.seed or not a.seed2:
            ap.error("compare requires two domains: python run.py compare <a> <b>")
        w, g, _ = load()
        return do_compare(w, g, a.seed, a.seed2)
    elif a.cmd == "assistant":
        q_arg = a.question or a.seed
        if not q_arg:
            ap.error("assistant requires a question: python run.py assistant \"<question>\"")
        w, g, _ = load()
        return do_assistant(w, g, q_arg)
    elif a.cmd == "ingest":
        f_arg = a.file or a.seed
        w, g, _ = load()
        return do_ingest(w, g, f_arg)
    else:  # all
        gen()
        w, g, ms = load()
        print("World loaded and graph built in %d ms (%d domains)" % (ms, len(w.recs)))
        do_cluster(w, g)
        print()
        import score
        score.main()
        meta = json.load(open(os.path.join(DATA, "meta.json")))
        for seed in meta["demo_seeds"].values():
            print()
            show(g.pivot(seed))
        do_casefile(meta["demo_seeds"]["domain"], 0.45, w, g)
    return 0


if __name__ == "__main__":
    sys.exit(main())