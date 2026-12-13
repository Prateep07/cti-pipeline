"""CIA Layer: Data provenance, source trust tiers, and HMAC hash-chained audit logging."""
from __future__ import annotations

import hashlib
import hmac
import json
import time

TRUST_TIERS = ("high", "medium", "low", "untrusted")
TRUST_WEIGHTS = {
    "high": 1.0,
    "medium": 0.7,
    "low": 0.4,
    "untrusted": 0.1,
}

_HIGH_TRUST_SOURCES = frozenset(
    {
        "cisa.gov",
        "mitre.org",
        "mandiant.com",
        "intel471",
        "unit42",
        "paloaltonetworks.com",
        "thedfirreport.com",
        "microsoft.com",
        "kaspersky",
        "recordedfuture",
        "zscaler",
    }
)
_MEDIUM_TRUST_SOURCES = frozenset(
    {
        "cloudsek.com",
        "cyble.com",
        "lab52",
        "cyberthreat_eval_100days",
        "vendor-x",
        "vendor-y",
    }
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_obj(obj) -> str:
    return sha256_bytes(json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8"))


def infer_trust_tier(source: str | None, explicit_tier: str | None = None) -> str:
    if explicit_tier in TRUST_TIERS:
        return explicit_tier
    s = (source or "").lower().strip()
    if not s:
        return "untrusted"
    if any(k in s for k in _HIGH_TRUST_SOURCES):
        return "high"
    if any(k in s for k in _MEDIUM_TRUST_SOURCES):
        return "medium"
    if "untrusted" in s or "mirror" in s or "unknown" in s:
        return "untrusted"
    return "low"


def ingest_record(rec: dict, default_tlp: str = "TLP:GREEN") -> dict:
    """Compute ingest SHA-256 and provenance metadata for a CTI report record."""
    source = rec.get("source", "")
    tier = infer_trust_tier(source, rec.get("trust_tier"))
    tlp = (rec.get("tlp") or default_tlp).upper()
    return {
        "doc_id": rec["id"],
        "source": source,
        "trust_tier": tier,
        "tlp": tlp,
        "ingest_sha256": sha256_text(rec.get("text", "")),
        "ts": time.time(),
    }


def append(log: list[dict], stage: str, in_hash: str, out_hash: str, meta: dict, key: bytes) -> dict:
    """Append an HMAC-SHA256 hash-chained audit record to `log`."""
    prev = log[-1]["mac"] if log else "genesis"
    rec = {
        "stage": stage,
        "in": in_hash,
        "out": out_hash,
        "prev": prev,
        "ts": time.time(),
        **meta,
    }
    body = json.dumps(rec, sort_keys=True).encode("utf-8")
    rec["mac"] = hmac.new(key, body, hashlib.sha256).hexdigest()
    log.append(rec)
    return rec


def verify(log: list[dict], key: bytes, check_stage_links: bool = True) -> bool:
    """Verify HMAC chain integrity and stage-to-stage (in == prev out) continuity."""
    prev = "genesis"
    prev_out: str | None = None
    for r in log:
        body = {k: v for k, v in r.items() if k != "mac"}
        mac = hmac.new(key, json.dumps(body, sort_keys=True).encode("utf-8"), hashlib.sha256).hexdigest()
        if r.get("prev") != prev or not hmac.compare_digest(mac, r.get("mac", "")):
            return False
        if check_stage_links and prev_out is not None and r.get("in") != prev_out:
            return False
        prev = r["mac"]
        prev_out = r.get("out")
    return True
