"""Export approved (`status == 'verified'`) CTI items as JSON, CSV, or STIX 2.1 bundle."""
from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .normalize import normalize_value

_STIX_NS = uuid.UUID("7f3b5486-9f6d-4b27-b6de-5c11c9e78101")

_STIX_PATTERN_TEMPLATES = {
    "ipv4": "[ipv4-addr:value = '{val}']",
    "ipv6": "[ipv6-addr:value = '{val}']",
    "domain": "[domain-name:value = '{val}']",
    "url": "[url:value = '{val}']",
    "email": "[email-addr:value = '{val}']",
    "md5": "[file:hashes.MD5 = '{val}']",
    "sha1": "[file:hashes.'SHA-1' = '{val}']",
    "sha256": "[file:hashes.'SHA-256' = '{val}']",
}


def filter_approved(items_by_doc: dict[str, list[dict]]) -> dict[str, list[dict]]:
    """Return only items whose post-verification status is `verified`."""
    return {
        doc_id: [dict(it) for it in items if it.get("status") == "verified"]
        for doc_id, items in items_by_doc.items()
    }


def _stix_id(sdo_type: str, key: str) -> str:
    return f"{sdo_type}--{uuid.uuid5(_STIX_NS, f'{sdo_type}:{key}')}"


def to_stix2_bundle(items_by_doc: dict[str, list[dict]]) -> dict:
    """Build a STIX 2.1 JSON bundle containing only verified items."""
    approved = filter_approved(items_by_doc)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects: dict[str, dict] = {}

    for doc_id, items in approved.items():
        for it in items:
            t = it["type"]
            val = normalize_value(t, it["value"])
            escaped = val.replace("'", "\\'")
            if t in _STIX_PATTERN_TEMPLATES:
                sid = _stix_id("indicator", f"{t}:{val}")
                objects.setdefault(
                    sid,
                    {
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": sid,
                        "created": now,
                        "modified": now,
                        "name": f"{t}: {val}",
                        "pattern": _STIX_PATTERN_TEMPLATES[t].format(val=escaped),
                        "pattern_type": "stix",
                        "valid_from": now,
                        "confidence": int(round(float(it.get("confidence", 1.0)) * 100)),
                        "labels": [it.get("role", "unknown"), f"source_doc:{doc_id}"],
                    },
                )
            elif t == "cve":
                sid = _stix_id("vulnerability", val)
                objects.setdefault(
                    sid,
                    {
                        "type": "vulnerability",
                        "spec_version": "2.1",
                        "id": sid,
                        "created": now,
                        "modified": now,
                        "name": val,
                        "external_references": [{"source_name": "cve", "external_id": val}],
                    },
                )
            elif t == "attack_technique":
                sid = _stix_id("attack-pattern", val)
                objects.setdefault(
                    sid,
                    {
                        "type": "attack-pattern",
                        "spec_version": "2.1",
                        "id": sid,
                        "created": now,
                        "modified": now,
                        "name": val,
                        "external_references": [{"source_name": "mitre-attack", "external_id": val}],
                    },
                )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(_STIX_NS, str(sorted(objects)))}",
        "objects": list(objects.values()),
    }


def export_approved(items_by_doc: dict[str, list[dict]], fmt: str, out_path: str | Path) -> Path:
    """Write approved (`status == 'verified'`) items to `out_path` in json, csv, or stix2."""
    approved = filter_approved(items_by_doc)
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fmt_l = fmt.lower()

    if fmt_l == "json":
        p.write_text(json.dumps(approved, indent=2, ensure_ascii=False), encoding="utf-8")
    elif fmt_l == "stix2":
        bundle = to_stix2_bundle(approved)
        p.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
    elif fmt_l == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(
            buf,
            fieldnames=["doc_id", "type", "value", "normalized_value", "role", "confidence", "status", "quote"],
        )
        writer.writeheader()
        for doc_id, items in approved.items():
            for it in items:
                writer.writerow(
                    {
                        "doc_id": doc_id,
                        "type": it["type"],
                        "value": it["value"],
                        "normalized_value": normalize_value(it["type"], it["value"]),
                        "role": it.get("role", "unknown"),
                        "confidence": it.get("confidence", 1.0),
                        "status": it.get("status", "verified"),
                        "quote": it.get("quote", ""),
                    }
                )
        p.write_text(buf.getvalue(), encoding="utf-8")
    else:
        raise ValueError(f"unsupported export format: {fmt}")
    return p
