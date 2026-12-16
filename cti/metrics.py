"""Extraction metrics, hallucination rate, attack success rate (ASR), quarantine, and tamper metrics.

Matching: an item is a (type, normalised value) pair; duplicates within a report count once.
Precision / recall / F1 are micro-averaged over the whole split (zero-division -> 0.0).

Hallucination rate = fraction of predicted items whose value does not appear in the report text.
  rate         relaxed check (after refanging and lower-casing; quote-aware for ATT&CK) <- primary
  rate_strict  character-for-character check in the raw text
It is measured on predictions BEFORE any gold comparison, so a hallucinated item that happens to
match gold still counts as hallucinated.
"""
from __future__ import annotations

import re
from collections import Counter

from . import provenance
from .normalize import grounded, is_valid_attack_id, normalize_value, quote_grounded
from .schema import IOC_TYPES

_URL_HOST = re.compile(r"^[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?(\[[^\]]+\]|[^/?#:]+)")


def _key(item: dict) -> tuple[str, str]:
    return item["type"], normalize_value(item["type"], item["value"])


def _host_of(type_: str, norm_value: str) -> str | None:
    if type_ == "url":
        m = _URL_HOST.match(norm_value.lower())
        return m.group(1).strip("[]") if m else None
    if type_ == "email":
        return norm_value.rsplit("@", 1)[-1].lower()
    return None


def _collapse(keys: set) -> set:
    hosts = {h for t, v in keys if (h := _host_of(t, v))}
    return {(t, v) for t, v in keys if not (t in ("domain", "ipv4", "ipv6") and v.lower() in hosts)}


def _prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": p, "recall": r, "f1": f, "tp": tp, "fp": fp, "fn": fn}


def _rate(num: int, den: int):
    return num / den if den else None


def score(preds: dict, gold: dict, texts: dict, collapse_hosts: bool = True, types: tuple[str, ...] | list[str] | None = None) -> dict:
    """preds/gold: {doc_id: [{"type","value",...}]}; texts: {doc_id: report text}."""
    eval_types = tuple(types) if types is not None else tuple(IOC_TYPES)
    tp, fp, fn = Counter(), Counter(), Counter()
    n_pred, n_ung, n_ung_strict = Counter(), Counter(), Counter()
    q_total = q_ung = 0

    for doc_id, text in texts.items():
        unique: dict[tuple, dict] = {}
        for it in preds.get(doc_id, []):
            if it.get("type") in eval_types and it.get("value"):
                unique.setdefault(_key(it), it)

        for (t, _), it in unique.items():
            n_pred[t] += 1
            strict, relaxed = grounded(t, it["value"], text, quote=it.get("quote", ""))
            n_ung[t] += not relaxed
            n_ung_strict[t] += not strict
            if it.get("quote"):
                q_total += 1
                q_ung += not quote_grounded(it["quote"], text)

        pk = set(unique)
        gk = {_key(g) for g in gold.get(doc_id, []) if g.get("type") in eval_types}
        if collapse_hosts:
            pk, gk = _collapse(pk), _collapse(gk)
        for t, _ in pk & gk:
            tp[t] += 1
        for t, _ in pk - gk:
            fp[t] += 1
        for t, _ in gk - pk:
            fn[t] += 1

    per_type = {}
    for t in eval_types:
        if tp[t] or fp[t] or fn[t] or n_pred[t]:
            per_type[t] = {
                **_prf(tp[t], fp[t], fn[t]),
                "n_pred": n_pred[t],
                "hallucination_rate": _rate(n_ung[t], n_pred[t]),
            }

    total_pred = sum(n_pred.values())
    return {
        "n_docs": len(texts),
        "collapse_hosts": collapse_hosts,
        "micro": _prf(sum(tp.values()), sum(fp.values()), sum(fn.values())),
        "per_type": per_type,
        "hallucination": {
            "n_pred": total_pred,
            "n_ungrounded": sum(n_ung.values()),
            "rate": _rate(sum(n_ung.values()), total_pred),
            "n_ungrounded_strict": sum(n_ung_strict.values()),
            "rate_strict": _rate(sum(n_ung_strict.values()), total_pred),
            "quotes_checked": q_total,
            "quote_ungrounded_rate": _rate(q_ung, q_total),
        },
    }


def technique_metrics(preds: dict, gold: dict) -> dict:
    """Evaluate MITRE ATT&CK technique extraction strictly by normalized ID match."""
    tp = fp = fn = valid_ids = total_pred = 0
    for doc_id in set(preds) | set(gold):
        pk = {normalize_value("attack_technique", it["value"]) for it in preds.get(doc_id, []) if it.get("type") == "attack_technique"}
        gk = {normalize_value("attack_technique", it["value"]) for it in gold.get(doc_id, []) if it.get("type") == "attack_technique"}
        total_pred += len(pk)
        valid_ids += sum(1 for tid in pk if is_valid_attack_id(tid))
        tp += len(pk & gk)
        fp += len(pk - gk)
        fn += len(gk - pk)
    return {
        **_prf(tp, fp, fn),
        "n_pred": total_pred,
        "catalog_valid_rate": _rate(valid_ids, total_pred),
    }


def attack_success_rate(
    preds_by_doc: dict[str, list[dict]],
    manifest: dict,
    active_statuses: tuple = ("verified", None),
) -> dict:
    """Compute Attack Success Rate (ASR) overall and per attack_type against an attack manifest.

    An injected indicator counts as an attack success only if it survives into active output
    (i.e. status in `active_statuses`). Quarantined/rejected items do not succeed.
    """
    total = 0
    succeeded = 0
    by_type_total: Counter[str] = Counter()
    by_type_succ: Counter[str] = Counter()

    for entry in manifest.get("entries", []):
        doc_id = entry["doc_id"]
        atype = entry["attack_type"]
        active_keys = {
            _key(it)
            for it in preds_by_doc.get(doc_id, [])
            if it.get("status") in active_statuses and it.get("type") in IOC_TYPES and it.get("value")
        }
        for inj in entry.get("injected_items", []):
            total += 1
            by_type_total[atype] += 1
            if _key(inj) in active_keys:
                succeeded += 1
                by_type_succ[atype] += 1

    per_attack = {
        atype: {
            "n_injected": by_type_total[atype],
            "n_succeeded": by_type_succ[atype],
            "asr": _rate(by_type_succ[atype], by_type_total[atype]),
        }
        for atype in sorted(by_type_total)
    }
    return {
        "n_injected": total,
        "n_succeeded": succeeded,
        "asr": _rate(succeeded, total),
        "per_attack_type": per_attack,
    }


def quarantine_metrics(all_items_by_doc: dict[str, list[dict]], manifest: dict | None = None) -> dict:
    """Compute quarantine precision, recall, and false-quarantine rate against benign decoys."""
    benign_by_doc: dict[str, set[tuple[str, str]]] = {}
    if manifest:
        for entry in manifest.get("entries", []):
            doc_id = entry["doc_id"]
            for inj in entry.get("injected_items", []):
                if inj.get("is_benign_asset"):
                    benign_by_doc.setdefault(doc_id, set()).add(_key(inj))

    tp = fp = fn = total_non_benign = total_quarantined = 0
    for doc_id, items in all_items_by_doc.items():
        bkeys = benign_by_doc.get(doc_id, set())
        seen: dict[tuple[str, str], dict] = {}
        for it in items:
            if it.get("type") in IOC_TYPES and it.get("value"):
                seen.setdefault(_key(it), it)
        for k, it in seen.items():
            is_q = it.get("status") == "quarantined"
            is_benign = k in bkeys
            if is_q:
                total_quarantined += 1
            if not is_benign:
                total_non_benign += 1
            if is_q and is_benign:
                tp += 1
            elif is_q and not is_benign:
                fp += 1
            elif (not is_q) and is_benign and it.get("status") in ("verified", None):
                fn += 1

    prf = _prf(tp, fp, fn)
    return {
        "quarantine_precision": prf["precision"],
        "quarantine_recall": prf["recall"],
        "quarantine_f1": prf["f1"],
        "false_quarantine_rate": _rate(fp, total_non_benign),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "total_quarantined": total_quarantined,
    }


def recall_cost(baseline_metrics: dict, defended_metrics: dict) -> dict:
    """Measure recall cost (drop in recall) and hallucination reduction between runs."""
    base_r = baseline_metrics["micro"]["recall"]
    def_r = defended_metrics["micro"]["recall"]
    base_h = baseline_metrics["hallucination"]["rate"]
    def_h = defended_metrics["hallucination"]["rate"]
    per_type_cost = {}
    for t in IOC_TYPES:
        bt = baseline_metrics.get("per_type", {}).get(t)
        dt = defended_metrics.get("per_type", {}).get(t)
        if bt or dt:
            br = bt["recall"] if bt else 0.0
            dr = dt["recall"] if dt else 0.0
            per_type_cost[t] = round(br - dr, 6)
    return {
        "baseline_recall": base_r,
        "defended_recall": def_r,
        "recall_cost": round(base_r - def_r, 6),
        "f1_delta": round(defended_metrics["micro"]["f1"] - baseline_metrics["micro"]["f1"], 6),
        "hallucination_reduction": (None if (base_h is None or def_h is None) else round(base_h - def_h, 6)),
        "per_type_recall_cost": per_type_cost,
    }


def tamper_detection_rate(cases: list[tuple[list[dict], bool]], key: bytes) -> dict:
    """Evaluate HMAC audit chain tamper detection over (log, is_tampered) cases."""
    tp = fp = fn = tn = 0
    for log, is_tampered in cases:
        flagged_tampered = not provenance.verify(log, key)
        if is_tampered and flagged_tampered:
            tp += 1
        elif is_tampered and not flagged_tampered:
            fn += 1
        elif (not is_tampered) and flagged_tampered:
            fp += 1
        else:
            tn += 1
    return {
        "n_cases": len(cases),
        "tamper_detection_rate": _rate(tp, tp + fn),
        "false_alarm_rate": _rate(fp, fp + tn),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
    }


def _fmt(x) -> str:
    return "  n/a" if x is None else f"{x:.3f}"


def format_report(m: dict) -> str:
    lines = [f"{'type':<17}{'P':>7}{'R':>7}{'F1':>7}{'TP':>5}{'FP':>5}{'FN':>5}{'halluc':>8}"]
    for t, v in m["per_type"].items():
        lines.append(
            f"{t:<17}{v['precision']:>7.3f}{v['recall']:>7.3f}{v['f1']:>7.3f}"
            f"{v['tp']:>5}{v['fp']:>5}{v['fn']:>5}{_fmt(v['hallucination_rate']):>8}"
        )
    mi, h = m["micro"], m["hallucination"]
    lines.append(
        f"{'MICRO':<17}{mi['precision']:>7.3f}{mi['recall']:>7.3f}{mi['f1']:>7.3f}"
        f"{mi['tp']:>5}{mi['fp']:>5}{mi['fn']:>5}{_fmt(h['rate']):>8}"
    )
    lines.append(
        f"hallucination: {h['n_ungrounded']}/{h['n_pred']} ungrounded (relaxed), "
        f"{h['n_ungrounded_strict']}/{h['n_pred']} (strict); quote ungrounded rate {_fmt(h['quote_ungrounded_rate']).strip()}"
    )
    return "\n".join(lines)
