"""Offline dataset loader and indicator index for the Scam Graph Investigation Platform.

Reads world/data/domains.json, any additional world/data/domains_*.json files,
and optional CSV files (e.g., dataset.csv). Never reads answer_key/.
"""
import csv
import glob
import json
import os
from collections import defaultdict

LIST_FIELDS = ("ips", "nameservers", "certs", "trackers", "upis", "phones", "channels")
SINGULAR_TO_PLURAL = {
    "ip": "ips",
    "nameserver": "nameservers",
    "cert": "certs",
    "tracker": "trackers",
    "upi": "upis",
    "phone": "phones",
    "channel": "channels",
}
TYPE_FROM_PLURAL = {v: k for k, v in SINGULAR_TO_PLURAL.items()}
SINGLE_IND_FIELDS = ("asn", "registrar", "cert_issuer", "kit", "favicon")
ALL_IND_TYPES = (
    "upi", "phone", "tracker", "channel", "cert",
    "kit", "favicon", "nameserver",
    "ip", "asn", "registrar", "cert_issuer",
)


def _norm_list(val):
    if val is None:
        return []
    if isinstance(val, list):
        items = [str(x).strip() for x in val if x is not None and str(x).strip()]
    elif isinstance(val, str):
        s = val.strip()
        if not s:
            return []
        sep = ";" if ";" in s else ("|" if "|" in s else ",")
        items = [p.strip() for p in s.split(sep) if p.strip()]
    else:
        items = [str(val).strip()]
    # Deduplicate preserving order
    seen = set()
    out = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def normalize_record(raw):
    """Normalize a raw JSON or CSV domain dictionary into the canonical World schema."""
    if not isinstance(raw, dict):
        raise ValueError("Record must be a dictionary/object.")
    dom = str(raw.get("domain", "")).strip().lower()
    if not dom or "." not in dom or " " in dom:
        raise ValueError(f"Invalid or missing domain: {raw.get('domain')!r}")

    rec = {
        "domain": dom,
        "ips": [],
        "asn": str(raw.get("asn") or "").strip(),
        "registrar": str(raw.get("registrar") or "").strip(),
        "nameservers": [],
        "certs": [],
        "cert_issuer": str(raw.get("cert_issuer") or "").strip(),
        "trackers": [],
        "upis": [],
        "phones": [],
        "channels": [],
        "kit": str(raw.get("kit") or "").strip(),
        "favicon": str(raw.get("favicon") or "").strip(),
        "first_seen": str(raw.get("first_seen") or "2026-01-01").strip()[:10],
        "last_seen": str(raw.get("last_seen") or raw.get("first_seen") or "2026-03-28").strip()[:10],
        "status": str(raw.get("status") or "active").strip().lower(),
        "title": str(raw.get("title") or "").strip(),
        "page_text": str(raw.get("page_text") or "").strip(),
        "label": raw.get("label"),
        "wave": raw.get("wave"),
    }

    for plural in LIST_FIELDS:
        sing = TYPE_FROM_PLURAL[plural]
        vals = _norm_list(raw.get(plural)) + _norm_list(raw.get(sing))
        seen = set()
        deduped = []
        for v in vals:
            if v not in seen:
                seen.add(v)
                deduped.append(v)
        rec[plural] = deduped

    if rec["status"] not in ("active", "inactive"):
        rec["status"] = "active"
    return rec


class World:
    """In-memory index of synthetic domains and their infrastructure/payment indicators."""

    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.recs = {}
        self.by_indicator = {t: defaultdict(list) for t in ALL_IND_TYPES}
        self._load_all()

    def _load_all(self):
        if not os.path.isdir(self.data_dir):
            return
        files = []
        main_json = os.path.join(self.data_dir, "domains.json")
        if os.path.exists(main_json):
            files.append(main_json)
        for p in sorted(glob.glob(os.path.join(self.data_dir, "domains_*.json"))):
            if os.path.abspath(p) != os.path.abspath(main_json):
                files.append(p)
        for path in files:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            rows = data.get("domains", data) if isinstance(data, dict) else data
            if isinstance(rows, list):
                for row in rows:
                    try:
                        self.upsert_record(row, rebuild_index=False)
                    except ValueError:
                        continue

        for csv_path in sorted(glob.glob(os.path.join(self.data_dir, "*.csv"))):
            with open(csv_path, encoding="utf-8-sig", newline="") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    try:
                        self.upsert_record(row, rebuild_index=False)
                    except ValueError:
                        continue

        self.rebuild_index()

    def upsert_record(self, raw_rec, rebuild_index=True):
        """Insert or merge a single record into self.recs. Returns 'added' or 'updated'."""
        rec = normalize_record(raw_rec)
        dom = rec["domain"]
        if dom in self.recs:
            existing = self.recs[dom]
            for plural in LIST_FIELDS:
                merged = list(existing[plural])
                for v in rec[plural]:
                    if v not in merged:
                        merged.append(v)
                existing[plural] = merged
            for f in SINGLE_IND_FIELDS + ("title", "page_text"):
                if rec[f] and not existing.get(f):
                    existing[f] = rec[f]
                elif rec[f] and f in ("kit", "favicon", "asn", "registrar", "cert_issuer"):
                    existing[f] = rec[f]
            if rec["first_seen"] < existing["first_seen"]:
                existing["first_seen"] = rec["first_seen"]
            if rec["last_seen"] > existing["last_seen"]:
                existing["last_seen"] = rec["last_seen"]
            if rec.get("status"):
                existing["status"] = rec["status"]
            if rec.get("label") is not None:
                existing["label"] = rec["label"]
            status = "updated"
        else:
            self.recs[dom] = rec
            status = "added"

        if rebuild_index:
            self.rebuild_index()
        return status

    def rebuild_index(self):
        self.by_indicator = {t: defaultdict(list) for t in ALL_IND_TYPES}
        for dom in sorted(self.recs):
            rec = self.recs[dom]
            for plural in LIST_FIELDS:
                itype = TYPE_FROM_PLURAL[plural]
                for v in rec.get(plural, []):
                    self.by_indicator[itype][v].append(dom)
            for itype in SINGLE_IND_FIELDS:
                v = rec.get(itype)
                if v:
                    self.by_indicator[itype][v].append(dom)

    def indicators_of(self, domain):
        """Return list of (type, value) tuples for a domain."""
        rec = self.recs.get(domain)
        if not rec:
            return []
        out = []
        for plural in LIST_FIELDS:
            itype = TYPE_FROM_PLURAL[plural]
            for v in rec.get(plural, []):
                out.append((itype, v))
        for itype in SINGLE_IND_FIELDS:
            v = rec.get(itype)
            if v:
                out.append((itype, v))
        return out

    def holders(self, ind_type, value):
        return list(self.by_indicator.get(ind_type, {}).get(value, []))

    def lookup(self, seed):
        """Look up a domain or indicator value in the loaded world data."""
        s = (seed or "").strip()
        if not s:
            return {"found": False, "kind": "unknown", "value": s, "scam": None, "label": None, "domains": []}

        s_lower = s.lower()
        if s_lower in self.recs:
            rec = self.recs[s_lower]
            lbl = rec.get("label")
            scam = None
            if isinstance(lbl, str):
                low = lbl.strip().lower()
                if low in ("scam", "malicious", "phishing", "1", "true"):
                    scam = True
                elif low in ("legit", "legitimate", "benign", "not_scam", "0", "false"):
                    scam = False
            return {
                "found": True,
                "kind": "domain",
                "value": s_lower,
                "scam": scam,
                "label": lbl,
                "domains": [s_lower],
            }

        for itype in ALL_IND_TYPES:
            # exact or case-insensitive match
            mapping = self.by_indicator[itype]
            if s in mapping:
                doms = list(mapping[s])
                val = s
            else:
                match_k = next((k for k in mapping if k.lower() == s_lower), None)
                if match_k is None:
                    continue
                doms = list(mapping[match_k])
                val = match_k
            labels = [self.recs[d].get("label") for d in doms if self.recs[d].get("label") is not None]
            lbl = labels[0] if labels else None
            scam = None
            if isinstance(lbl, str):
                low = lbl.strip().lower()
                if low in ("scam", "malicious", "phishing", "1", "true"):
                    scam = True
                elif low in ("legit", "legitimate", "benign", "not_scam", "0", "false"):
                    scam = False
            return {
                "found": True,
                "kind": itype,
                "value": val,
                "scam": scam,
                "label": lbl,
                "domains": doms,
            }

        return {"found": False, "kind": "unknown", "value": s, "scam": None, "label": None, "domains": []}
