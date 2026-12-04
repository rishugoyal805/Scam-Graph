"""Case File builder (JSON + PDF) for Scam Graph investigations."""
import hashlib
import io
import os
from datetime import datetime, timezone


def build(world, res):
    """Build a structured investigation case file from a pivot result."""
    doms = res.get("domains", [])
    if not doms:
        return {"error": "Cannot build case file: no linked domains in pivot result."}

    seed_val = res.get("seed_value", doms[0]["domain"])
    digest = hashlib.sha1(seed_val.encode("utf-8")).hexdigest()[:8].upper()
    case_id = f"CASE-{digest}"

    all_dates = []
    for d in doms:
        rec = world.recs.get(d["domain"], {})
        if rec.get("first_seen"):
            all_dates.append(rec["first_seen"])
        if rec.get("last_seen"):
            all_dates.append(rec["last_seen"])
    active_from = min(all_dates) if all_dates else "N/A"
    active_to = max(all_dates) if all_dates else "N/A"

    inds = res.get("indicators", [])
    upis = sorted({i["value"] for i in inds if i["type"] == "upi"})
    phones = sorted({i["value"] for i in inds if i["type"] == "phone"})
    channels = sorted({i["value"] for i in inds if i["type"] == "channel"})
    ips = sorted({i["value"] for i in inds if i["type"] == "ip"})
    registrars = sorted({i["value"] for i in inds if i["type"] == "registrar"})
    dom_names = [d["domain"] for d in doms]

    max_hops = max(d["hops"] for d in doms)
    summary = (
        f"Case {case_id} covers {len(doms)} linked domains discovered within {max_hops} hop(s) of "
        f"{res.get('seed_type')} '{seed_val}' (confidence threshold {round(res.get('threshold', 0.45)*100)}%).\n\n"
        f"Observed active infrastructure window: {active_from} to {active_to}. "
        f"Identified {len(upis)} UPI ID(s), {len(phones)} phone number(s), {len(channels)} messaging channel(s), "
        f"and {len(ips)} IP address(es). {len(res.get('not_used', []))} weak/decoy overlaps were deliberately excluded.\n\n"
        f"Assessment: Likely impersonation (unverified). Human analyst verification is required before action."
    )

    actions = []
    if dom_names:
        actions.append({
            "agency": "Domain Registrars & Abuse Desks",
            "action": "Review suspected phishing/impersonation domains for policy violation and suspension.",
            "targets": dom_names[:20],
        })
    if ips:
        actions.append({
            "agency": "Hosting Providers / ASN Abuse Contacts",
            "action": "Inspect hosting accounts associated with corroborated scam infrastructure.",
            "targets": ips[:15],
        })
    if upis or phones:
        actions.append({
            "agency": "NPCI / PSP Payment Fraud & Telecom Abuse",
            "action": "Flag synthetic payment handles and scam phone lines for fraud review.",
            "targets": (upis + phones)[:20],
        })
    if channels:
        actions.append({
            "agency": "Messaging Platform Trust & Safety",
            "action": "Review linked messaging channels distributing scam lures.",
            "targets": channels[:15],
        })

    timeline = []
    for d in sorted(doms, key=lambda x: (world.recs.get(x["domain"], {}).get("first_seen", ""), x["domain"])):
        rec = world.recs.get(d["domain"], {})
        timeline.append({
            "first_seen": rec.get("first_seen", ""),
            "last_seen": rec.get("last_seen", ""),
            "status": rec.get("status", "unknown"),
            "domain": d["domain"],
            "confidence": round(d["confidence"], 4),
            "hops": d["hops"],
        })

    ind_rows = []
    for d in doms:
        why = d["path"][-1]["reason"] if d.get("path") else "Investigation seed"
        ind_rows.append({
            "indicator": d["domain"],
            "type": "domain",
            "confidence": d["confidence"],
            "hops": d["hops"],
            "evidence": why,
        })
    for i in inds[:40]:
        ind_rows.append({
            "indicator": i["value"],
            "type": i["type"],
            "confidence": i["confidence"],
            "hops": 1,
            "evidence": f"Observed on {len(i['found_on'])} linked domain(s) (global holders: {i.get('total_holders', len(i['found_on']))})",
        })

    return {
        "case_id": case_id,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict": "Likely impersonation (unverified)",
        "seed_type": res.get("seed_type"),
        "seed_value": seed_val,
        "threshold": res.get("threshold", 0.45),
        "summary": summary,
        "actions": actions,
        "how_to_report": (
            "Preserve this JSON/PDF case file and review each draft manually before sending to registrar, "
            "hosting, payment, or cybercrime reporting desks. Never auto-send unverified notices."
        ),
        "timeline": timeline,
        "indicators": ind_rows,
        "domains": dom_names,
        "registrars": registrars,
        "ips": ips,
        "upis": upis,
        "phones": phones,
        "channels": channels,
        "not_used_count": len(res.get("not_used", [])),
    }


def _pdf_escape(text):
    safe = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(text))
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pure_python_pdf(lines):
    """Build a valid multi-page PDF 1.4 document using only the Python standard library."""
    lines_per_page = 48
    pages = [lines[i:i + lines_per_page] for i in range(0, max(1, len(lines)), lines_per_page)]
    objects = []  # 1-indexed via list index + 1

    # Object 1: Catalog, Object 2: Pages, Object 3: Font
    objects.append("<< /Type /Catalog /Pages 2 0 R >>")
    objects.append("")  # placeholder for Pages
    objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    page_obj_ids = []
    for page_lines in pages:
        stream_cmds = ["BT", "/F1 10 Tf", "50 760 Td", "14 TL"]
        for ln in page_lines:
            stream_cmds.append(f"({_pdf_escape(ln)}) Tj T*")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")

        content_id = len(objects) + 1
        objects.append(f"<< /Length {len(stream_bytes)} >>\nstream\n{stream_bytes.decode('latin-1')}\nendstream")

        page_id = len(objects) + 1
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
        )
        page_obj_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_obj_ids)} >>"

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for idx, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n{body}\nendobj\n".encode("latin-1"))

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("latin-1"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
    )
    return bytes(out)


def write_pdf(case, target):
    """Write the case file as a PDF to a file path or binary buffer."""
    lines = [
        f"SCAM GRAPH CASE FILE: {case.get('case_id', 'CASE')}",
        f"Generated: {case.get('generated_at', '')}",
        f"Verdict: {case.get('verdict', 'Likely impersonation (unverified)')}",
        f"Seed: {case.get('seed_type')} = {case.get('seed_value')}",
        "-" * 78,
    ]
    for para in case.get("summary", "").split("\n\n"):
        for i in range(0, len(para), 88):
            lines.append(para[i:i + 88])
        lines.append("")

    lines.append("RECOMMENDED ACTIONS:")
    for act in case.get("actions", []):
        lines.append(f"* {act['agency']}: {act['action']}")
        for tgt in act.get("targets", [])[:8]:
            lines.append(f"    - {tgt}")
    lines.append("")
    lines.append("TOP INDICATORS & EVIDENCE:")
    for row in case.get("indicators", [])[:35]:
        ev = str(row.get("evidence", ""))[:58]
        lines.append(f"  [{row['type']}] {row['indicator']} | {round(row['confidence']*100)}% | {ev}")

    pdf_bytes = _build_pure_python_pdf(lines)
    if isinstance(target, (str, os.PathLike)):
        with open(target, "wb") as f:
            f.write(pdf_bytes)
    else:
        target.write(pdf_bytes)
    return target
