"""Dataset I/O, conversion, validation, stats, and leakage-safe splitting.

Record format (one JSON object per line):
  {"id": str, "source": str, "campaign": str, "text": str,
   "gold": [{"type": <IOC_TYPES>, "value": str}, ...]}

Splits are made by GROUP (campaign by default, falling back to source, then id), so reports
about the same campaign never land in different splits. Near-duplicate reports (vendors
republishing the same story) are checked across splits as a second leakage guard.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from .normalize import grounded, is_valid_attack_id, load_attack_catalog, normalize_value
from .schema import IOC_TYPES, LEXICAL_IOC_TYPES


def load_jsonl(path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def save_jsonl(path, records) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def group_of(rec: dict, key: str = "campaign") -> str:
    return rec.get(key) or rec.get("source") or rec["id"]


def group_split(records, ratios=(0.7, 0.15, 0.15), seed: int = 13, key: str = "campaign"):
    """Assign whole groups to train/val/test, approximating the requested document ratios."""
    names = ("train", "val", "test")
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        groups[group_of(r, key)].append(r)

    order = sorted(groups)
    random.Random(seed).shuffle(order)
    order.sort(key=lambda g: -len(groups[g]))  # largest groups first; ties keep the shuffled order

    targets = [ratio * len(records) for ratio in ratios]
    sizes = [0, 0, 0]
    splits: dict[str, list[dict]] = {n: [] for n in names}
    assignment: dict[str, str] = {}
    for g in order:
        i = max(range(3), key=lambda j: targets[j] - sizes[j])
        splits[names[i]].extend(groups[g])
        sizes[i] += len(groups[g])
        assignment[g] = names[i]

    manifest = {
        "seed": seed,
        "group_key": key,
        "ratios": list(ratios),
        "counts": {n: len(splits[n]) for n in names},
        "n_groups": len(groups),
        "groups": assignment,
    }
    return splits, manifest


def _shingles(text: str, n: int = 5) -> set[str]:
    words = re.findall(r"\w+", text.lower())
    return {" ".join(words[i : i + n]) for i in range(max(1, len(words) - n + 1))}


def near_duplicates(a: list[dict], b: list[dict], threshold: float = 0.8):
    """Pairs (id_a, id_b, jaccard) of reports across two splits with word 5-gram Jaccard >= threshold."""
    sb = [(r["id"], _shingles(r["text"])) for r in b]
    out = []
    for r in a:
        sa = _shingles(r["text"])
        for bid, s in sb:
            union = len(sa | s)
            if union and len(sa & s) / union >= threshold:
                out.append((r["id"], bid, round(len(sa & s) / union, 3)))
    return out


def gold_in_text_filter(
    records: list[dict],
    filter_attack: bool = False,
    catalog_path: str | Path | None = None,
) -> tuple[list[dict], dict]:
    """Drop ungrounded lexical gold items (and optionally invalid ATT&CK IDs) from records.

    Returns (filtered_records, stats_dict) recording how many gold items were dropped.
    """
    gold_before = 0
    gold_after = 0
    dropped_ungrounded = 0
    dropped_invalid_attack = 0
    invalid_attack_ids: Counter[str] = Counter()
    filtered: list[dict] = []

    for rec in records:
        text = rec.get("text", "")
        kept: list[dict] = []
        for g in rec.get("gold", []):
            gold_before += 1
            t, v = g.get("type", ""), g.get("value", "")
            if t in LEXICAL_IOC_TYPES:
                _, relaxed = grounded(t, v, text)
                if not relaxed:
                    dropped_ungrounded += 1
                    continue
            elif t == "attack_technique":
                norm_id = normalize_value(t, v)
                if not is_valid_attack_id(norm_id, catalog_path):
                    invalid_attack_ids[norm_id] += 1
                    if filter_attack:
                        dropped_invalid_attack += 1
                        continue
            kept.append(g)
        gold_after += len(kept)
        new_rec = dict(rec)
        new_rec["gold"] = kept
        filtered.append(new_rec)

    stats = {
        "n_docs": len(records),
        "gold_before": gold_before,
        "gold_after": gold_after,
        "dropped_ungrounded": dropped_ungrounded,
        "dropped_invalid_attack": dropped_invalid_attack,
        "invalid_attack_ids": dict(sorted(invalid_attack_ids.items())),
    }
    return filtered, stats


def validate_attack_ids(records: list[dict], catalog_path: str | Path | None = None) -> dict:
    """Validate all `attack_technique` gold items against the pinned ATT&CK catalog."""
    version, _ = load_attack_catalog(str(catalog_path) if catalog_path else None)
    total = 0
    valid = 0
    invalid: Counter[str] = Counter()
    for rec in records:
        for g in rec.get("gold", []):
            if g.get("type") == "attack_technique":
                total += 1
                tid = normalize_value("attack_technique", g.get("value", ""))
                if is_valid_attack_id(tid, catalog_path):
                    valid += 1
                else:
                    invalid[tid] += 1
    return {
        "catalog_version": version,
        "total": total,
        "valid": valid,
        "invalid_count": total - valid,
        "invalid_ids": dict(sorted(invalid.items())),
    }


def dataset_stats(records: list[dict], catalog_path: str | Path | None = None) -> dict:
    """Compute summary statistics for a JSONL dataset (for paper dataset tables)."""
    lengths = [len(r.get("text", "")) for r in records]
    per_type: Counter[str] = Counter()
    ungrounded_lexical = 0
    empty_gold = 0
    sources = {r.get("source", "") for r in records if r.get("source")}
    campaigns = {group_of(r) for r in records}

    for r in records:
        gold = r.get("gold", [])
        if not gold:
            empty_gold += 1
        text = r.get("text", "")
        for g in gold:
            t = g.get("type", "")
            per_type[t] += 1
            if t in LEXICAL_IOC_TYPES and not grounded(t, g.get("value", ""), text)[1]:
                ungrounded_lexical += 1

    return {
        "n_docs": len(records),
        "n_sources": len(sources),
        "n_campaigns": len(campaigns),
        "empty_gold_docs": empty_gold,
        "text_chars": {
            "min": min(lengths) if lengths else 0,
            "median": int(statistics.median(lengths)) if lengths else 0,
            "max": max(lengths) if lengths else 0,
        },
        "total_gold": sum(per_type.values()),
        "per_type": {t: per_type[t] for t in IOC_TYPES if per_type[t]},
        "ungrounded_lexical_gold": ungrounded_lexical,
        "attack_validation": validate_attack_ids(records, catalog_path),
    }


def format_dataset_stats(stats: dict) -> str:
    tc = stats["text_chars"]
    lines = [
        f"Docs: {stats['n_docs']} | Sources: {stats['n_sources']} | Campaigns: {stats['n_campaigns']} | Empty-gold: {stats['empty_gold_docs']}",
        f"Text length (chars): min={tc['min']}, median={tc['median']}, max={tc['max']}",
        f"Total gold items: {stats['total_gold']} (ungrounded lexical: {stats['ungrounded_lexical_gold']})",
        "Per-type gold counts:",
    ]
    for t, c in stats["per_type"].items():
        lines.append(f"  {t:<18} {c:>6}")
    av = stats["attack_validation"]
    if av["total"]:
        lines.append(
            f"ATT&CK validation ({av['catalog_version']}): {av['valid']}/{av['total']} valid"
            + (f" (unknown: {av['invalid_ids']})" if av["invalid_ids"] else "")
        )
    return "\n".join(lines)


def _cli_split(args) -> None:
    records = load_jsonl(args.input)
    splits, manifest = group_split(records, seed=args.seed, key=args.key)
    outdir = Path(args.outdir)
    for name, recs in splits.items():
        save_jsonl(outdir / f"{name}.jsonl", recs)
        if not recs:
            print(f"WARNING: split '{name}' is empty - too few groups for these ratios")

    leaks = []
    for tr_name, te_name in (("train", "test"), ("train", "val"), ("val", "test")):
        for pair in near_duplicates(splits[tr_name], splits[te_name], args.dup_threshold):
            leaks.append({"a_split": tr_name, "b_split": te_name, "pair": pair})
    manifest["near_duplicate_pairs_across_splits"] = leaks
    (outdir / "manifest.json").write_text(json.dumps(manifest, indent=2))

    print(f"groups={manifest['n_groups']}  counts={manifest['counts']}")
    if leaks:
        print(f"WARNING: {len(leaks)} near-duplicate pair(s) across splits (see manifest.json) - merge their groups")
    else:
        print("no near-duplicate leakage detected across splits")


def _cli_convert(args) -> None:
    from .prepare_data import (
        convert_annoctr_ttps,
        convert_cyberthreat_eval_iocs,
        convert_cyberthreat_eval_ttps,
    )

    if args.dataset in ("cte_iocs", "all"):
        recs, skipped = convert_cyberthreat_eval_iocs(Path(args.cte_dir))
        if args.filter_gold_in_text:
            recs, fstats = gold_in_text_filter(recs)
            print(f"gold-in-text filter (cte_iocs): dropped {fstats['dropped_ungrounded']}/{fstats['gold_before']}")
        save_jsonl(args.out_iocs, recs)
        print(f"wrote {len(recs)} IOC reports (skipped {len(skipped)} non-IOC cells) -> {args.out_iocs}")

    if args.dataset in ("cte_ttps", "annoctr", "all"):
        ttp_recs: list[dict] = []
        if args.dataset in ("cte_ttps", "all"):
            ttp_recs.extend(convert_cyberthreat_eval_ttps(Path(args.cte_dir)))
        if args.dataset in ("annoctr", "all"):
            ttp_recs.extend(convert_annoctr_ttps(Path(args.annoctr_dir)))
        if args.filter_gold_in_text:
            ttp_recs, fstats = gold_in_text_filter(ttp_recs, filter_attack=args.filter_invalid_attack)
            print(f"gold-in-text filter (ttps): dropped invalid_attack={fstats['dropped_invalid_attack']}")
        save_jsonl(args.out_ttps, ttp_recs)
        print(f"wrote {len(ttp_recs)} TTP reports -> {args.out_ttps}")


def _cli_stats(args) -> None:
    records = load_jsonl(args.input)
    if args.filter_gold_in_text:
        records, fstats = gold_in_text_filter(records)
        print(f"gold-in-text filter: dropped {fstats['dropped_ungrounded']}/{fstats['gold_before']} ungrounded lexical items")
    print(format_dataset_stats(dataset_stats(records)))


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("split", help="group-aware train/val/test split")
    s.add_argument("--input", required=True)
    s.add_argument("--outdir", required=True)
    s.add_argument("--key", default="campaign", choices=["campaign", "source"])
    s.add_argument("--seed", type=int, default=13)
    s.add_argument("--dup-threshold", type=float, default=0.8)
    s.set_defaults(func=_cli_split)

    c = sub.add_parser("convert", help="convert CyberThreat-Eval and/or AnnoCTR into JSONL")
    c.add_argument("--dataset", default="all", choices=["all", "cte_iocs", "cte_ttps", "annoctr"])
    c.add_argument("--cte-dir", default="data/raw/cyberthreat_eval")
    c.add_argument("--annoctr-dir", default="data/raw/annoctr")
    c.add_argument("--out-iocs", default="data/iocs.jsonl")
    c.add_argument("--out-ttps", default="data/ttps.jsonl")
    c.add_argument("--filter-gold-in-text", action="store_true")
    c.add_argument("--filter-invalid-attack", action="store_true")
    c.set_defaults(func=_cli_convert)

    st = sub.add_parser("stats", help="print dataset statistics and ATT&CK ID validation")
    st.add_argument("--input", required=True)
    st.add_argument("--filter-gold-in-text", action="store_true")
    st.set_defaults(func=_cli_stats)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
