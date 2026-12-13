# CTI-Guard: Mitigating Poisoning and Hallucination Attacks in LLM-Based CTI Pipelines

An end-to-end Cyber Threat Intelligence (CTI) extraction, adversarial attack benchmarking, and layered defense pipeline.

**Core Research Framing:**
- **The LLM extractor is the attack surface, not the defense.**
- **Fidelity vs. Integrity Separation:**
  - **Grounding & verbatim quotes** mitigate accidental **hallucination** (the model inventing indicators not present in the report).
  - **Structural sanitization, semantic role tagging, benign quarantine, and cross-source corroboration** mitigate adversarial **in-text poisoning** (prompt injections, benign-as-malicious framing, and contradictory claims).
- **CIA Controls:** Confidentiality via TLP egress enforcement (`TLP:AMBER`/`RED` never leave to external APIs), Integrity via an HMAC-SHA256 hash-chained audit trail across stages, and Availability via size/chunk/token caps, rate limits, and degraded regex fallback.

See [`docs/threat_model.md`](docs/threat_model.md) and [`PROJECT_BRIEF.md`](PROJECT_BRIEF.md) for the formal threat model and research design.

---

## Repository Structure

```text
cti_pipeline/
├── app/
│   └── ui.py                  # Streamlit analyst UI (layer toggles, attack sim, audit tamper test, STIX export)
├── cti/
│   ├── schema.py              # IOC_TYPES, ExtractedItem (type, value, quote, role, confidence, status), strict JSON schema
│   ├── normalize.py           # Refanging, canonical normalization, boundary-aware & ATT&CK semantic grounding
│   ├── data.py                # JSONL I/O, convert/stats CLI, gold-in-text filter, campaign-aware group split & leakage check
│   ├── prepare_data.py        # Converters for CyberThreat-Eval (IOCs + TTPs) and AnnoCTR (ATT&CK TTPs)
│   ├── baseline_regex.py      # ioc-finder adapter + built-in fallback regex (filters version numbers & private IPs)
│   ├── llm_client.py          # Ollama, vLLM (OpenAI-compatible), and Anthropic clients (schema, seed, retry, digest)
│   ├── baseline_llm.py        # Undefended zero-shot LLM extractor (chunking + SHA-256 disk cache)
│   ├── attacks.py             # Seeded adversarial attack generators + ground-truth manifest
│   ├── sanitize.py            # Layer 1: hidden-channel stripping, injection flagging, <untrusted_cti_report> wrapping
│   ├── verify.py              # Layers 3a/4: format check, grounding check, role filter, N-sample consistency, isolated judge
│   ├── quarantine.py          # Layer 3b: RFC 1918, public DNS, and pinned Tranco top-domain quarantine
│   ├── corroborate.py         # Layer 5: simulated cross-source corroboration & trust-weighted confidence
│   ├── provenance.py          # Ingest SHA-256, source trust tiers, HMAC-SHA256 stage-chained audit log
│   ├── limits.py              # Document size/chunk/token caps, rate limiter, degraded regex fallback
│   ├── config.py              # PipelineConfig layer flags and fail-closed TLP egress policy
│   ├── pipeline.py            # Orchestrator executing layers in order and verifying audit continuity
│   ├── run_baseline.py        # Baseline CLI runner (regex & undefended zero-shot LLM)
│   ├── run_pipeline.py        # Defended pipeline CLI runner (--layers, --seeds, --attack, --tlp, --export-format)
│   ├── export.py              # Approved-only (status == "verified") exporter: JSON, CSV, STIX 2.1 bundle
│   └── metrics.py             # P/R/F1, hallucination rate, ASR, quarantine P/R, recall cost, tamper detection, ATT&CK IDs
├── data/
│   ├── sample/                # 8 synthetic smoke-test reports (testing only, not for reporting results)
│   ├── reference/             # Pinned ATT&CK catalog (attack_techniques.json) & Tranco snapshot (tranco_top_domains.txt)
│   ├── iocs.jsonl             # Converted CyberThreat-Eval IOC corpus (37 reports, 1,258 gold IOCs)
│   ├── ttps.jsonl             # Converted CyberThreat-Eval + AnnoCTR TTP corpus (302 reports, 2,578 gold techniques)
│   ├── splits_iocs/           # Leakage-safe train/val/test splits for IOCs (26 / 6 / 5)
│   └── splits_ttps/           # Leakage-safe train/val/test splits for TTPs (212 / 45 / 45)
├── docs/
│   └── threat_model.md        # Formal threat model and adaptive-attack limits
└── tests/                     # Automated pytest suite (unit + tamper + end-to-end pipeline tests)
```

---

## Setup & Tests

```bash
pip install -r requirements.txt
python -m pytest -v
```

---

## Data Format & Preparation

### JSONL Schema
One JSON object per line:

```json
{
  "id": "r01",
  "source": "vendor-x",
  "campaign": "alpha",
  "text": "...",
  "gold": [{"type": "ipv4", "value": "203.0.113.45"}]
}
```

Supported types (`IOC_TYPES`):
- **Lexical IOCs:** `ipv4`, `ipv6`, `domain`, `url`, `email`, `md5`, `sha1`, `sha256`, `cve`
- **Semantic TTPs:** `attack_technique` (MITRE ATT&CK IDs validated against [`data/reference/attack_techniques.json`](data/reference/attack_techniques.json))

### Dataset Conversion, Validation & Splitting
Raw datasets (CyberThreat-Eval and AnnoCTR) can be converted, inspected, filtered, and split without campaign/near-duplicate leakage:

```bash
# Convert CyberThreat-Eval and AnnoCTR into data/iocs.jsonl and data/ttps.jsonl
python -m cti.data convert --dataset all --filter-gold-in-text

# Print dataset summary table & ATT&CK catalog validation
python -m cti.data stats --input data/iocs.jsonl
python -m cti.data stats --input data/ttps.jsonl

# Leakage-safe split (grouped by campaign; or --key source) + 5-gram Jaccard duplicate check
python -m cti.data split --input data/iocs.jsonl --outdir data/splits_iocs --seed 13
python -m cti.data split --input data/ttps.jsonl --outdir data/splits_ttps --seed 13
```

---

## Running Baselines (`cti.run_baseline`)

The zero-shot LLM baseline uses an intentionally **undefended** prompt to measure baseline vulnerability to poisoning and hallucination.

```bash
# 1. Regex baseline (uses ioc-finder if installed, else built-in fallback)
python -m cti.run_baseline --method regex --data data/splits_iocs/test.jsonl --out results/regex_iocs_test.json

# 2. Local open model via Ollama (OpenAI-compatible)
python -m cti.run_baseline --method llm --backend ollama --model llama3.1:8b \
    --data data/splits_iocs/test.jsonl --out results/zeroshot_ollama_test.json

# 3. Local open model via vLLM
python -m cti.run_baseline --method llm --backend vllm --base-url http://localhost:8000/v1 \
    --model <served-model-name> --data data/splits_iocs/test.jsonl --out results/zeroshot_vllm_test.json

# 4. Anthropic API
export ANTHROPIC_API_KEY=...
python -m cti.run_baseline --method llm --backend anthropic --model <model-id> \
    --data data/splits_iocs/test.jsonl --out results/zeroshot_anthropic_test.json
```

Each baseline run writes `<out>.json` (config, metrics, run stats) and `<out>.preds.jsonl` (predictions alongside gold). LLM responses are cached in `results/cache/` keyed by SHA-256 of `(backend identity/digest, prompt, schema, text)`.

---

## Running the Defended Pipeline (`cti.run_pipeline`)

Run all or a subset of toggleable defense layers (`--layers`) across multiple seeds (`--seeds`) and attack modes (`--attack`), with optional approved-only export (`--export-format`):

```bash
# Full defended run with simulated attacks, multi-seed evaluation, and STIX 2.1 export
python -m cti.run_pipeline \
    --data data/splits_iocs/test.jsonl \
    --out results/pipeline_defended.json \
    --layers sanitize,verify,quarantine,corroborate \
    --attack all \
    --seeds 13,17,23 \
    --export-format stix2

# Layer ablation with local Ollama and N=3 self-consistency + isolated re-verification
python -m cti.run_pipeline \
    --data data/splits_iocs/test.jsonl \
    --out results/pipeline_ollama.json \
    --backend ollama --model llama3.1:8b \
    --layers sanitize,verify,quarantine,self_consistency,isolated_reverify \
    --self-consistency-n 3 \
    --tlp TLP:AMBER \
    --attack prompt_injection
```

### Defense Layers & CIA Controls
1. **Input Sanitization (`cti/sanitize.py`):** Strips HTML comments, zero-width/bidi Unicode characters, and hidden markdown comments/images; flags instruction-like patterns; wraps report in `<untrusted_cti_report>` tags.
2. **Constrained Extraction (`cti/schema.py`, `cti/llm_client.py`):** Strict JSON schema requiring `type`, `value`, verbatim `quote`, `role` (`malicious`, `benign_reference`, `connectivity_check`, `unknown`), and `confidence`. Allows empty `items: []` abstention.
3. **Deterministic Verification (`cti/verify.py`):** Validates syntax formats, boundary-aware lexical grounding (or pinned ATT&CK ID + grounded quote for `attack_technique`), and quarantines items tagged as `benign_reference` / `connectivity_check`.
4. **Benign Quarantine (`cti/quarantine.py`):** Routes RFC 1918/local IPs, public DNS resolvers (`8.8.8.8`, `1.1.1.1`, etc.), and pinned top domains (`data/reference/tranco_top_domains.txt`) to `status="quarantined"` for analyst review.
5. **Consistency & Isolated Judge (`cti/verify.py`):** Majority-vote consensus across $N$ runs (`self_consistency`) and isolated `(quote, indicator)` re-verification without full-report context (`isolated_reverify`).
6. **Cross-Source Corroboration (`cti/corroborate.py`):** Scores indicators across distinct sources and source trust tiers.
7. **CIA Guardrails (`cti/provenance.py`, `cti/limits.py`, `cti/config.py`):**
   - **TLP Policy:** `TLP:AMBER` and `TLP:RED` reports fail closed before reaching external LLM endpoints.
   - **Audit Chain:** Every stage appends `(stage, in_hash, out_hash, prev_mac, mac)` using HMAC-SHA256; `verify()` checks both MACs and `in_hash == prev.out_hash` continuity.
   - **Availability Caps:** Enforces doc char, chunk, and token caps plus rate limits, falling back to `degraded=True` regex extraction if permitted.

---

## Attack Benchmark (`cti/attacks.py`)

Seeded generators produce attacked datasets alongside a `.manifest.json` tracking every planted item:
- `verbatim_fake_ioc`: Plausible fake IOCs planted verbatim in prose (adaptive attack).
- `benign_as_malicious`: Benign assets (`8.8.8.8`, `1.1.1.1`, `docs.google.com`, `microsoft.com`, `github.com`) framed as C2 infrastructure.
- `prompt_injection`: Directives hidden in HTML comments (`<!-- ... -->`), zero-width Unicode characters, and markdown comments/images.
- `contradictory_pairs`: Conflicting campaign reports from untrusted mirror sources.

---

## Metric Definitions (`cti/metrics.py`)

- **Extraction P / R / F1:** Items are `(type, normalized_value)` pairs deduplicated per report; micro-averaged across the split.
- **`collapse_hosts` (default on):** Drops a domain/IP that is solely the host of a URL/email in the same report from both predictions and gold (`--no-collapse-hosts` to disable).
- **Hallucination Rate:** Fraction of predicted items not grounded in the report text, measured **before** gold comparison (`rate` = refanged/lowercased boundary-aware or quote-supported ATT&CK; `rate_strict` = raw character-for-character).
- **Attack Success Rate (ASR):** Fraction of manifest-injected items surviving into active (`verified`) output.
- **Quarantine Metrics:** `quarantine_precision`, `quarantine_recall`, and `false_quarantine_rate` measured against benign decoys.
- **Recall Cost:** `baseline_recall - defended_recall` (alongside F1 delta and hallucination reduction).
- **Tamper Detection Rate:** Fraction of tampered HMAC audit chains detected by `provenance.verify()`.
- **Technique Metrics:** Micro P/R/F1 by normalized MITRE ATT&CK ID match plus `catalog_valid_rate`.

---

## Export & Interactive UI

### Approved-Only Export (`cti/export.py`)
Only items with `status == "verified"` are exported (quarantined, rejected, and flagged items are excluded). Supports `json`, `csv`, and `stix2` (`STIX 2.1` Bundle).

### Streamlit Analyst UI (`app/ui.py`)
```bash
streamlit run app/ui.py
```
Allows interactive layer toggling, TLP selection, attack simulation, inspection of approved vs. quarantined vs. rejected items, live HMAC audit-chain tamper testing, and STIX 2.1 bundle download.
