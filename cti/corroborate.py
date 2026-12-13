"""Defense Layer 5: Simulated cross-source corroboration and trust-weighted confidence.

Aggregates extracted indicators across multiple reports/sources and scores each item
by distinct supporting sources and provenance trust tiers.
"""
from __future__ import annotations

from collections import defaultdict

from .normalize import normalize_value
from .provenance import TRUST_WEIGHTS, infer_trust_tier


def corroborate_batch(
    doc_results: dict[str, list[dict]],
    doc_meta: dict[str, dict],
    min_sources: int = 2,
    enforce_promotion: bool = False,
) -> tuple[dict[str, list[dict]], dict]:
    """Compute cross-source corroboration across a batch of documents.

    `doc_results`: {doc_id: [item_dict, ...]}
    `doc_meta`:    {doc_id: {"source": str, "trust_tier": str, ...}}

    When `enforce_promotion=True`, verified items supported by fewer than `min_sources`
    AND not coming from a `high`-trust source are moved to `status="quarantined"`.
    """
    evidence: dict[tuple[str, str], dict[str, float]] = defaultdict(dict)

    for doc_id, items in doc_results.items():
        meta = doc_meta.get(doc_id, {})
        source = meta.get("source") or doc_id
        tier = meta.get("trust_tier") or infer_trust_tier(source)
        weight = TRUST_WEIGHTS.get(tier, 0.5)
        for it in items:
            if it.get("status", "verified") != "verified":
                continue
            key = (it["type"], normalize_value(it["type"], it["value"]))
            prev = evidence[key].get(source, 0.0)
            evidence[key][source] = max(prev, weight)

    updated: dict[str, list[dict]] = {}
    corroborated_count = 0
    demoted_count = 0

    for doc_id, items in doc_results.items():
        meta = doc_meta.get(doc_id, {})
        source = meta.get("source") or doc_id
        tier = meta.get("trust_tier") or infer_trust_tier(source)
        new_items: list[dict] = []
        for raw_it in items:
            it = dict(raw_it)
            if it.get("status", "verified") == "verified":
                key = (it["type"], normalize_value(it["type"], it["value"]))
                src_weights = evidence[key]
                n_sources = len(src_weights)
                score = min(1.0, sum(src_weights.values()) / max(min_sources, 1))
                it["corroboration_sources"] = n_sources
                it["corroboration_score"] = round(score, 3)
                if n_sources >= min_sources:
                    corroborated_count += 1
                elif enforce_promotion and tier != "high":
                    it["status"] = "quarantined"
                    it["quarantine_reason"] = "uncorroborated_single_source"
                    demoted_count += 1
            new_items.append(it)
        updated[doc_id] = new_items

    summary = {
        "min_sources": min_sources,
        "enforce_promotion": enforce_promotion,
        "unique_verified_keys": len(evidence),
        "multi_source_keys": sum(1 for srcs in evidence.values() if len(srcs) >= min_sources),
        "corroborated_item_instances": corroborated_count,
        "demoted_single_source": demoted_count,
    }
    return updated, summary
