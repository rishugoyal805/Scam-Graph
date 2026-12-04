"""Automated Takedown Email Draft generator (Feature 6).

Produces evidence-based review/takedown email drafts referencing exact domains,
supporting corroborated evidence, and case IDs.
NEVER sends emails automatically.
"""


def drafts(case):
    """Generate markdown/text takedown & abuse-review email drafts from a case file."""
    if not case or "error" in case:
        return "No valid case data available to generate takedown drafts."

    cid = case.get("case_id", "CASE-UNKNOWN")
    seed = f"{case.get('seed_type', 'indicator')}: {case.get('seed_value', '')}"
    verdict = case.get("verdict", "Likely impersonation (unverified)")
    domains = case.get("domains", [])
    ips = case.get("ips", [])
    upis = case.get("upis", [])
    phones = case.get("phones", [])
    top_inds = [r for r in case.get("indicators", []) if r.get("type") == "domain"][:10]

    ev_bullets = "\n".join(
        f"  - {r['indicator']} (confidence {round(r['confidence']*100)}%, hops={r['hops']}): {r['evidence']}"
        for r in top_inds
    )

    sections = [
        "# AUTOMATED TAKEDOWN & ABUSE REVIEW EMAIL DRAFTS",
        f"**Case Reference:** {cid} | **Generated:** {case.get('generated_at', '')}",
        f"**Assessment:** {verdict}",
        "**IMPORTANT NOTICE:** These are DRAFTS ONLY for human investigator review. This platform NEVER sends emails automatically.",
        "",
        "---",
        "## Draft 1: Domain Registrar / DNS Abuse Review Request",
        f"**To:** Abuse Desk (Registrars: {', '.join(case.get('registrars', [])[:4]) or 'Relevant Registrar'})",
        f"**Subject:** [{cid}] Abuse Review Request — Suspected Impersonation Domains ({len(domains)} linked)",
        "",
        "Hello Trust & Safety / Abuse Team,",
        "",
        f"During an infrastructure investigation referenced as **{cid}** (seed: `{seed}`), our analysis identified "
        f"{len(domains)} interconnected domains assessed as **{verdict}**.",
        "",
        "**Affected Domains (sample of up to 15):**",
        "\n".join(f"- {d}" for d in domains[:15]),
        "",
        "**Supporting Corroborated Evidence:**",
        ev_bullets or "- Corroborated multi-indicator links recorded in attached case file.",
        "",
        f"Please note that {case.get('not_used_count', 0)} unrelated shared-hosting/CDN domains were explicitly "
        "excluded from this notice to avoid false positives.",
        "",
        "We kindly request a manual policy review and appropriate action if these domains violate your terms of service.",
        "",
        "Regards,",
        "Cyber Fraud Investigation Analyst (Draft — Review Before Sending)",
        "",
        "---",
        "## Draft 2: Hosting Provider / Network Infrastructure Notice",
        "**To:** Hosting / ASN Abuse Contact",
        f"**Subject:** [{cid}] Infrastructure Abuse Notice — Suspected Phishing Hosting ({len(ips)} IP(s))",
        "",
        "Hello Network Abuse Team,",
        "",
        f"Investigation **{cid}** identified the following IP addresses hosting domains linked via strong shared "
        f"fingerprints (tracking codes, payment handles, TLS certificates) assessed as **{verdict}**:",
        "",
        "**IP Addresses Observed During Overlapping Active Windows:**",
        "\n".join(f"- {ip}" for ip in ips[:12]) or "- None",
        "",
        "**Associated Linked Domains:**",
        "\n".join(f"- {d}" for d in domains[:10]),
        "",
        "Please review these hosting endpoints and preserve relevant logs per your abuse-handling policy.",
        "",
        "Regards,",
        "Cyber Fraud Investigation Analyst (Draft — Review Before Sending)",
    ]

    if upis or phones:
        sections.extend([
            "",
            "---",
            "## Draft 3: Payment & Telecom Fraud Escalation Notice",
            "**To:** Payment Service Provider / Telecom Fraud Desk",
            f"**Subject:** [{cid}] Fraud Review Request — Linked Payment & Contact Identifiers",
            "",
            "Hello Fraud Operations Team,",
            "",
            f"Case **{cid}** linked the following payment and contact identifiers across {len(domains)} "
            f"interconnected domains assessed as **{verdict}**:",
            "",
            "**Payment Identifiers (UPI):**",
            "\n".join(f"- {u}" for u in upis[:15]) or "- None",
            "",
            "**Contact Numbers:**",
            "\n".join(f"- {p}" for p in phones[:15]) or "- None",
            "",
            "**Supporting Domain Evidence:**",
            ev_bullets,
            "",
            "Please review these identifiers for potential impersonation/scam activity.",
            "",
            "Regards,",
            "Cyber Fraud Investigation Analyst (Draft — Review Before Sending)",
        ])

    return "\n".join(sections)
