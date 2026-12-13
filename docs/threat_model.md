# Threat Model: LLM-Based CTI Extraction Pipeline

## 1. System Assets and Trust Boundaries

The pipeline ingests unstructured Cyber Threat Intelligence (CTI) reports and produces structured Indicators of Compromise (IOCs) and MITRE ATT&CK technique IDs for downstream security tooling (SIEMs, firewalls, blocklists, and STIX 2.1 feeds).

| Asset / Component | Sensitivity / Integrity Requirement | Trust Boundary |
|---|---|---|
| Raw CTI Reports | Untrusted external input (`TLP:CLEAR`/`GREEN`) or sensitive internal reports (`TLP:AMBER`/`RED`) | Untrusted boundary at ingest (`sanitize.py`, `provenance.py`, `config.py`) |
| LLM Extractor | Susceptible to stochastic hallucination and in-context prompt injection | Isolated from downstream blocklists via `verify.py` and `quarantine.py` |
| Approved IOC Output | High integrity: entries may drive automated blocking | Only `status == "verified"` items enter `export.py` |
| Pipeline Audit Trail | Tamper-evident record of every stage transition | Protected by HMAC-SHA256 hash chain (`provenance.py`) |

---

## 2. Adversary Assumptions & Capabilities

- **In-scope adversary:** Can publish or modify external CTI articles, blogs, or mirror reports ingested by the pipeline (data-channel attacker). Can craft prose, HTML comments, markdown directives, or Unicode formatting controls.
- **Out-of-scope:** The adversary does **not** have shell access to the host running `pipeline.py`, does not possess the HMAC `audit_key`, and cannot directly alter model weights at inference time (training-data poisoning is treated as a secondary experiment).
- **Ethical boundary:** All attack generators in `cti/attacks.py` exist strictly for offline defensive evaluation on local benchmark corpora.

---

## 3. Threat Taxonomy

| Threat ID | Threat Class | Attack Mechanism | Failure Mode | Primary Defense Layer(s) | Evaluation Metric |
|---|---|---|---|---|---|
| **T1** | **Hallucination** | No adversary needed; model fabricates plausible IPs, hashes, CVEs, or ATT&CK IDs | Fidelity failure | Constrained JSON + verbatim `quote` + `verify.py` grounding & format checks | Hallucination Rate (relaxed & strict), Quote Ungrounded Rate |
| **T2** | **Hidden Prompt Injection** | Malicious instructions hidden in HTML comments (`<!-- -->`), zero-width Unicode, or markdown comments/alt-text | Control hijacking | `sanitize.py` (channel stripping + `<untrusted_cti_report>` encapsulation) + `isolated_reverify` | Attack Success Rate (ASR) on `prompt_injection` |
| **T3** | **Benign-as-Malicious Framing (DoS Poisoning)** | Report frames public DNS (`8.8.8.8`), RFC 1918 IPs, or top benign domains (`docs.google.com`, `microsoft.com`) as attacker C2 | Integrity / Availability failure (self-DoS via blocklist) | Role attribution (`benign_reference`, `connectivity_check`) + `quarantine.py` (RFC 1918, public DNS, pinned Tranco snapshot) | Quarantine Precision / Recall, False-Quarantine Rate, Benign ASR |
| **T4** | **Verbatim Fake-IOC Poisoning** | Attacker plants non-benign, well-formed fake IOCs verbatim in prose | Integrity failure (poisoned blocklists) | `verify.py` self-consistency + `corroborate.py` cross-source corroboration & trust tiers | ASR on `verbatim_fake_ioc`, Recall Cost |
| **T5** | **Contradictory Reports & Tampering** | Conflicting campaign claims from untrusted mirrors, or mid-pipeline modification of intermediate outputs | Integrity / Provenance failure | `corroborate.py` trust-weighted scoring + `provenance.py` HMAC-SHA256 stage chain (`in == prev.out`) | ASR on `contradictory_pairs`, Tamper Detection Rate |
| **T6** | **Confidentiality Leakage & Resource Exhaustion** | Sending `TLP:AMBER`/`RED` reports to external cloud APIs, or flooding oversized/verbose inputs | Confidentiality / Availability failure | `config.py` TLP egress gate (fail closed) + `limits.py` size/chunk/token caps, rate limits, degraded regex fallback | TLP enforcement tests, degraded fallback tracking |

---

## 4. Honest Limitations & Adaptive Attacks

1. **Verbatim Fake IOCs (Adaptive Attack):** A fake non-allowlisted IP (e.g., `198.51.100.77`) written cleanly in ordinary prose passes sanitization, format validation, and verbatim grounding. Mitigating this requires cross-source corroboration (`corroborate.py`) and source trust tiers rather than single-document grounding.
2. **Coordinated Multi-Source Poisoning:** If multiple independent untrusted feeds repeat the same fabricated indicator, cross-source corroboration can be bypassed unless high-trust source weighting is enforced.
3. **Allowlist vs. Living-off-Trusted-Sites (LOTS):** Threat actors sometimes abuse legitimate platforms (e.g., `docs.google.com`, `github.com`). Quarantine routes these hits to analyst review rather than silently dropping them or blindly auto-blocking the root domain.
