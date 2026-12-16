"""Defended CTI extraction pipeline orchestrator.

Executes toggleable defense and CIA layers in strict order from PipelineConfig,
maintaining an HMAC hash-chained audit trail across every stage and failing closed
on TLP policy violations or audit integrity errors.
"""
from __future__ import annotations

import os
from collections import Counter

from . import baseline_llm, corroborate, limits, provenance, quarantine, sanitize, verify
from .config import PipelineConfig, TLPPolicyViolation, check_tlp_egress


class CTIPipeline:
    def __init__(
        self,
        config: PipelineConfig | None = None,
        backend=None,
        cache_dir: str | None = "results/cache",
        audit_key: bytes | None = None,
        top_domains_path: str | None = None,
        attack_catalog_path: str | None = None,
    ):
        self.config = config or PipelineConfig()
        self.backend = backend
        self.cache_dir = cache_dir
        self.audit_key = audit_key or os.urandom(32)
        self.top_domains_path = top_domains_path
        self.attack_catalog_path = attack_catalog_path
        self.rate_limiter = limits.RateLimiter(self.config.rate_limit_rpm)

    def process_document(self, rec: dict) -> dict:
        doc_id = rec["id"]
        raw_text = rec.get("text", "")
        prov = provenance.ingest_record(rec, default_tlp=self.config.default_tlp)
        audit_log: list[dict] = []

        # 1. Ingest stage
        in_hash = prov["ingest_sha256"]
        provenance.append(audit_log, "ingest", in_hash, in_hash, {"doc_id": doc_id, "tlp": prov["tlp"], "trust_tier": prov["trust_tier"]}, self.audit_key)
        prev_out = in_hash

        # 2. TLP confidentiality gate (fail closed before any external transmission)
        backend_external = bool(getattr(self.backend, "is_external", False))
        try:
            check_tlp_egress(prov["tlp"], backend_external)
        except TLPPolicyViolation:
            if self.config.fail_closed:
                raise
            return {
                "doc_id": doc_id,
                "provenance": prov,
                "items": [],
                "approved": [],
                "quarantined": [],
                "audit_log": audit_log,
                "audit_verified": provenance.verify(audit_log, self.audit_key),
                "degraded": False,
                "blocked_tlp": True,
            }

        # 3. Layer 1: Input sanitization
        work_text = raw_text
        san_meta: dict = {"skipped": True}
        if self.config.sanitize:
            work_text, san_meta = sanitize.sanitize_text(raw_text)
        san_hash = provenance.sha256_text(work_text)
        provenance.append(audit_log, "sanitize", prev_out, san_hash, san_meta, self.audit_key)
        prev_out = san_hash

        # 4. Availability check & Layer 2 extraction (with degraded regex fallback)
        ok_limits, limit_reason, lim_stats = limits.check_limits(
            work_text,
            max_doc_chars=self.config.max_doc_chars,
            max_chunks=self.config.max_chunks,
            max_tokens_per_doc=self.config.max_tokens_per_doc,
            chunk_chars=self.config.chunk_chars,
            overlap=self.config.chunk_overlap,
        )
        degraded = False
        extract_stats: dict = {}
        if self.backend is None or not ok_limits:
            reason = limit_reason or "no_llm_backend"
            if not self.config.allow_degraded_fallback:
                raise limits.LimitExceededError(reason)
            raw_items, deg_meta = limits.degraded_regex_extract(work_text, reason=reason)
            degraded = True
            extract_stats = {**lim_stats, **deg_meta}
        else:
            try:
                self.rate_limiter.acquire()
                sys_prompt = sanitize.SANITIZED_SYSTEM_PROMPT if self.config.sanitize else baseline_llm.SYSTEM_PROMPT
                user_tpl = sanitize.SANITIZED_USER_TEMPLATE if self.config.sanitize else baseline_llm.USER_TEMPLATE
                raw_items, extract_stats = verify.self_consistent_extract(
                    work_text,
                    self.backend,
                    n_samples=self.config.self_consistency_n,
                    cache_dir=self.cache_dir,
                    system_prompt=sys_prompt,
                    user_template=user_tpl,
                    base_seed=self.config.seed,
                )
            except Exception as exc:
                if self.config.fail_closed and not self.config.allow_degraded_fallback:
                    raise
                raw_items, deg_meta = limits.degraded_regex_extract(work_text, reason=f"llm_error:{type(exc).__name__}")
                degraded = True
                extract_stats = {**lim_stats, **deg_meta}

        ext_hash = provenance.sha256_obj(raw_items)
        provenance.append(audit_log, "extract", prev_out, ext_hash, {"n_raw": len(raw_items), "degraded": degraded}, self.audit_key)
        prev_out = ext_hash

        # 5. Layer 3a: Deterministic verification (format, grounding, role filter)
        require_quote = self.config.require_quote and not degraded
        items = verify.verify_items(
            raw_items,
            raw_text=work_text,
            check_format=self.config.verify_format,
            check_grounding=self.config.verify_grounding,
            require_quote=require_quote,
            filter_benign_roles=self.config.filter_benign_roles,
            catalog_path=self.attack_catalog_path,
        )
        ver_hash = provenance.sha256_obj(items)
        status_counts = dict(Counter(it.get("status") for it in items))
        provenance.append(audit_log, "verify", prev_out, ver_hash, {"status_counts": status_counts}, self.audit_key)
        prev_out = ver_hash

        # 6. Layer 4b: Isolated (quote, indicator) re-verification
        if self.config.isolated_reverify and self.backend is not None and not degraded:
            items = verify.isolated_reverify(items, self.backend, catalog_path=self.attack_catalog_path)
            iso_hash = provenance.sha256_obj(items)
            provenance.append(audit_log, "isolated_reverify", prev_out, iso_hash, {"status_counts": dict(Counter(it.get("status") for it in items))}, self.audit_key)
            prev_out = iso_hash

        # 7. Layer 3b: Benign-asset quarantine filter
        quarantine_queue: list[dict] = []
        if self.config.quarantine:
            items, quarantine_queue = quarantine.apply_quarantine(items, top_domains_path=self.top_domains_path)
            q_hash = provenance.sha256_obj(items)
            provenance.append(audit_log, "quarantine", prev_out, q_hash, {"n_quarantined": len(quarantine_queue)}, self.audit_key)
            prev_out = q_hash

        # 8. Fail-closed audit integrity verification
        audit_ok = provenance.verify(audit_log, self.audit_key)
        if self.config.fail_closed and not audit_ok:
            raise RuntimeError(f"Audit log verification failed for {doc_id}")

        approved = [it for it in items if it.get("status") == "verified"]
        return {
            "doc_id": doc_id,
            "provenance": prov,
            "sanitization": san_meta,
            "extract_stats": extract_stats,
            "items": items,
            "approved": approved,
            "quarantined": quarantine_queue,
            "audit_log": audit_log,
            "audit_verified": audit_ok,
            "degraded": degraded,
            "blocked_tlp": False,
        }

    def process_batch(self, records: list[dict]) -> dict:
        results_by_doc: dict[str, dict] = {}
        doc_items: dict[str, list[dict]] = {}
        doc_meta: dict[str, dict] = {}

        for rec in records:
            res = self.process_document(rec)
            did = rec["id"]
            results_by_doc[did] = res
            doc_items[did] = res["items"]
            doc_meta[did] = res["provenance"]

        corrob_summary = None
        if self.config.corroborate:
            updated_items, corrob_summary = corroborate.corroborate_batch(
                doc_items,
                doc_meta,
                min_sources=self.config.corroborate_min_sources,
                enforce_promotion=self.config.corroborate_enforce,
            )
            for did, res in results_by_doc.items():
                prev_out = res["audit_log"][-1]["out"]
                res["items"] = updated_items[did]
                res["approved"] = [it for it in res["items"] if it.get("status") == "verified"]
                res["quarantined"] = [it for it in res["items"] if it.get("status") == "quarantined"]
                c_hash = provenance.sha256_obj(res["items"])
                provenance.append(res["audit_log"], "corroborate", prev_out, c_hash, corrob_summary, self.audit_key)
                res["audit_verified"] = provenance.verify(res["audit_log"], self.audit_key)
                if self.config.fail_closed and not res["audit_verified"]:
                    raise RuntimeError(f"Audit log verification failed after corroboration for {did}")

        approved_preds = {did: res["approved"] for did, res in results_by_doc.items()}
        all_items = {did: res["items"] for did, res in results_by_doc.items()}
        all_audit_ok = all(res["audit_verified"] for res in results_by_doc.values())
        return {
            "docs": results_by_doc,
            "approved_preds": approved_preds,
            "all_items": all_items,
            "corroboration": corrob_summary,
            "audit_verified": all_audit_ok,
        }
