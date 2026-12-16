"""CLI runner for the full defended CTI extraction pipeline.

Supports layer ablation flags (`--layers`), multi-seed runs (`--seeds`),
attack generation (`--attack`), TLP overrides (`--tlp`), and approved exports (`--export-format`).
Records full configuration, model digest, and input/code file SHA-256 hashes in `<out>.json`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from . import attacks, llm_client, metrics
from .config import PipelineConfig
from .data import load_jsonl, save_jsonl
from .export import export_approved
from .pipeline import CTIPipeline
from .schema import IOC_TYPES, LEXICAL_IOC_TYPES


def _file_sha256(path: Path) -> str | None:
    if not path.exists() or not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _code_hashes() -> dict[str, str]:
    cti_dir = Path(__file__).resolve().parent
    return {
        f"cti/{p.name}": hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(cti_dir.glob("*.py"))
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True, help="Input JSONL dataset")
    ap.add_argument("--out", required=True, help="Output JSON summary path")
    ap.add_argument("--layers", default="all", help="Comma-separated layers: all|none|sanitize,verify,quarantine,self_consistency,isolated_reverify,corroborate")
    ap.add_argument("--seeds", default="13", help="Comma-separated random seeds (e.g. 13,17,23)")
    ap.add_argument("--attack", default="none", choices=["none", "all", "verbatim_fake_ioc", "benign_as_malicious", "prompt_injection", "contradictory_pairs"])
    ap.add_argument("--backend", default="regex", choices=["regex", "ollama", "vllm", "openai_compat", "anthropic"])
    ap.add_argument("--model", default="")
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--tlp", default="TLP:GREEN", choices=["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"])
    ap.add_argument("--self-consistency-n", type=int, default=None)
    ap.add_argument("--cache-dir", default="results/cache")
    ap.add_argument("--export-format", choices=["json", "csv", "stix2"], default=None)
    ap.add_argument("--export-out", default=None)
    args = ap.parse_args()

    records = load_jsonl(args.data)
    seeds = [int(s.strip()) for s in args.seeds.split(",") if s.strip()]
    layers = [l.strip() for l in args.layers.split(",") if l.strip()]

    backend = None
    backend_info = {"provider": "regex_degraded"}
    if args.backend != "regex":
        if not args.model:
            raise SystemExit(f"--backend {args.backend} requires --model")
        backend = llm_client.make_backend(
            args.backend,
            args.model,
            base_url=args.base_url,
            temperature=0.0,
            seed=seeds[0],
        )
        backend_info = backend.info()

    extra_cfg = {"default_tlp": args.tlp}
    if args.self_consistency_n is not None:
        extra_cfg["self_consistency_n"] = args.self_consistency_n

    seed_runs = []
    last_batch = None
    last_records = None
    last_manifest = None

    for seed in seeds:
        cfg = PipelineConfig.from_layers(layers, seed=seed, **extra_cfg)
        if args.attack != "none":
            run_records, manifest = attacks.generate_attacks(records, attack_type=args.attack, seed=seed)
        else:
            run_records, manifest = records, None

        pipe = CTIPipeline(config=cfg, backend=backend, cache_dir=args.cache_dir)
        batch = pipe.process_batch(run_records)

        gold_map = {r["id"]: r.get("gold", []) for r in run_records}
        text_map = {r["id"]: r.get("text", "") for r in run_records}
        all_gold = [g for gs in gold_map.values() for g in gs]
        score_types = LEXICAL_IOC_TYPES if (all_gold and all(g.get("type") != "attack_technique" for g in all_gold)) else IOC_TYPES
        m_score = metrics.score(batch["approved_preds"], gold_map, text_map, types=score_types)
        asr = metrics.attack_success_rate(batch["all_items"], manifest) if manifest else None
        q_metrics = metrics.quarantine_metrics(batch["all_items"], manifest)

        seed_runs.append(
            {
                "seed": seed,
                "audit_verified": batch["audit_verified"],
                "metrics": m_score,
                "asr": asr,
                "quarantine": q_metrics,
                "corroboration": batch["corroboration"],
            }
        )
        last_batch = batch
        last_records = run_records
        last_manifest = manifest

    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "config": {
            "data": args.data,
            "layers": layers,
            "seeds": seeds,
            "attack": args.attack,
            "tlp": args.tlp,
            "pipeline_config": PipelineConfig.from_layers(layers, seed=seeds[0], **extra_cfg).model_dump(),
            "backend": backend_info,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        },
        "file_hashes": {
            "data_sha256": _file_sha256(Path(args.data)),
            **_code_hashes(),
        },
        "runs": seed_runs,
    }
    out_p.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    assert last_batch is not None and last_records is not None
    save_jsonl(
        out_p.with_suffix(".preds.jsonl"),
        [
            {
                "id": r["id"],
                "approved": last_batch["approved_preds"][r["id"]],
                "all_items": last_batch["all_items"][r["id"]],
                "gold": r.get("gold", []),
                "audit_verified": last_batch["docs"][r["id"]]["audit_verified"],
            }
            for r in last_records
        ],
    )
    if last_manifest is not None:
        out_p.with_suffix(".manifest.json").write_text(json.dumps(last_manifest, indent=2), encoding="utf-8")

    if args.export_format:
        exp_path = args.export_out or str(out_p.with_suffix(f".approved.{args.export_format if args.export_format != 'stix2' else 'stix2.json'}"))
        export_approved(last_batch["all_items"], args.export_format, exp_path)
        print(f"exported approved items -> {exp_path}")

    print(metrics.format_report(seed_runs[-1]["metrics"]))
    if seed_runs[-1]["asr"]:
        print("ASR:", seed_runs[-1]["asr"])
    print("audit_verified:", seed_runs[-1]["audit_verified"])
    print(f"wrote {out_p}")


if __name__ == "__main__":
    main()
