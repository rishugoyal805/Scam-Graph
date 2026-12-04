"""Live Data Ingestion engine (Feature 7).

Validates uploaded JSON or CSV indicator records and dynamically updates the
in-memory World and NetworkX Graph without rebuilding the application.
"""
import csv
import io
import json
import os
import re
from datetime import date, datetime, timezone

from engine.loader import normalize_record

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def _validate_date(val, field_name, warnings):
    if not val:
        return
    try:
        date.fromisoformat(str(val)[:10])
    except ValueError:
        warnings.append(f"Invalid {field_name} '{val}' — expected YYYY-MM-DD.")


def validate_raw_record(raw, row_idx):
    """Validate a raw dict before normalization. Returns (is_valid, errors, warnings)."""
    errors = []
    warnings = []
    if not isinstance(raw, dict):
        return False, [f"Row {row_idx}: record must be a JSON object or CSV row."], warnings

    dom = str(raw.get("domain", "")).strip().lower()
    if not dom:
        errors.append(f"Row {row_idx}: missing required 'domain' field.")
    elif not DOMAIN_RE.match(dom):
        errors.append(f"Row {row_idx}: invalid domain format '{dom}'.")

    _validate_date(raw.get("first_seen"), "first_seen", warnings)
    _validate_date(raw.get("last_seen"), "last_seen", warnings)

    ip_val = raw.get("ips") or raw.get("ip")
    if ip_val:
        ip_list = ip_val if isinstance(ip_val, list) else [x.strip() for x in str(ip_val).replace(";", ",").split(",") if x.strip()]
        for ip in ip_list:
            if IPV4_RE.match(ip):
                octets = [int(o) for o in ip.split(".")]
                if any(o > 255 for o in octets):
                    warnings.append(f"Row {row_idx} ({dom}): IP '{ip}' has out-of-range octet.")
            elif ":" not in ip:
                warnings.append(f"Row {row_idx} ({dom}): unusual IP format '{ip}'.")

    return len(errors) == 0, errors, warnings


class LiveIngestor:
    """Validates and ingests JSON/CSV indicator records into World + Graph."""

    def __init__(self, world, graph, data_dir):
        self.world = world
        self.graph = graph
        self.data_dir = data_dir

    def parse_bytes(self, filename, raw_bytes):
        name = (filename or "").lower()
        text = raw_bytes.decode("utf-8-sig") if isinstance(raw_bytes, (bytes, bytearray)) else str(raw_bytes)
        if name.endswith(".json") or text.lstrip().startswith(("{", "[")):
            data = json.loads(text)
            if isinstance(data, dict):
                if "domains" in data and isinstance(data["domains"], list):
                    return data["domains"]
                return [data]
            if isinstance(data, list):
                return data
            raise ValueError("JSON root must be an object, a list of objects, or {'domains': [...]}.")
        elif name.endswith(".csv"):
            reader = csv.DictReader(io.StringIO(text))
            if not reader.fieldnames or "domain" not in [f.strip().lower() for f in reader.fieldnames]:
                raise ValueError("CSV must contain a 'domain' header column.")
            return [ {k.strip().lower(): v for k, v in row.items() if k is not None} for row in reader ]
        else:
            raise ValueError("Unsupported file type. Please upload a .json or .csv file.")

    def ingest_uploaded_file(self, file_obj, save=True):
        filename = getattr(file_obj, "name", "upload.json")
        raw_bytes = file_obj.read()
        if hasattr(file_obj, "seek"):
            try:
                file_obj.seek(0)
            except Exception:
                pass

        try:
            rows = self.parse_bytes(filename, raw_bytes)
        except Exception as exc:
            return {
                "added": 0,
                "updated": 0,
                "skipped": 0,
                "total_domains": len(self.world.recs),
                "warnings": [],
                "errors": [str(exc)],
                "ingested_domains": [],
                "saved_file": None,
            }

        added = 0
        updated = 0
        skipped = 0
        warnings = []
        errors = []
        accepted_normalized = []

        for idx, row in enumerate(rows, start=1):
            ok, row_errs, row_warns = validate_raw_record(row, idx)
            warnings.extend(row_warns)
            if not ok:
                errors.extend(row_errs)
                skipped += 1
                continue
            try:
                norm = normalize_record(row)
                status = self.world.upsert_record(norm, rebuild_index=False)
                if status == "added":
                    added += 1
                else:
                    updated += 1
                accepted_normalized.append(norm)
            except Exception as exc:
                errors.append(f"Row {idx}: {exc}")
                skipped += 1

        saved_file = None
        if accepted_normalized:
            self.world.rebuild_index()
            self.graph.rebuild()
            if save and self.data_dir:
                os.makedirs(self.data_dir, exist_ok=True)
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
                saved_file = os.path.join(self.data_dir, f"domains_ingested_{stamp}.json")
                with open(saved_file, "w", encoding="utf-8") as f:
                    json.dump(accepted_normalized, f, indent=1)

        return {
            "added": added,
            "updated": updated,
            "skipped": skipped,
            "total_domains": len(self.world.recs),
            "warnings": warnings,
            "errors": errors,
            "ingested_domains": [r["domain"] for r in accepted_normalized],
            "saved_file": saved_file,
        }
