"""Streamlit UI for inspecting and demonstrating the defended CTI extraction pipeline.

Run:
  streamlit run app/ui.py
"""
from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import streamlit as st

from cti import attacks, export, llm_client, provenance
from cti.config import PipelineConfig, TLPPolicyViolation
from cti.data import load_jsonl
from cti.pipeline import CTIPipeline

st.set_page_config(page_title="CTI Guard — Defended Extraction Pipeline", layout="wide")
st.title("CTI Guard: Poisoning & Hallucination Defense Pipeline")

SAMPLE_FILES = [
    Path("data/sample/sample_reports.jsonl"),
    Path("data/splits_iocs/test.jsonl"),
    Path("data/splits_ttps/test.jsonl"),
]

with st.sidebar:
    st.header("Defense Layers")
    use_sanitize = st.checkbox("Layer 1: Input Sanitization & Delimiters", value=True)
    use_verify = st.checkbox("Layer 3a: Format, Grounding & Role Filter", value=True)
    use_quarantine = st.checkbox("Layer 3b: Benign Infrastructure Quarantine", value=True)
    sc_n = st.slider("Layer 4a: Self-Consistency Samples (N)", min_value=1, max_value=5, value=1)
    use_iso = st.checkbox("Layer 4b: Isolated Quote Re-Verification", value=False)
    use_corrob = st.checkbox("Layer 5: Cross-Source Corroboration", value=False)

    st.header("CIA & Model Policy")
    tlp = st.selectbox("Report TLP", ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:RED"], index=1)
    backend_kind = st.selectbox("Extractor Backend", ["regex (degraded)", "ollama", "vllm", "openai_compat"])
    model_name = st.text_input("Model ID", value="llama3.1:8b")
    base_url = st.text_input("Base URL (optional)", value="")

    st.header("Adversarial Attack Simulation")
    attack_mode = st.selectbox(
        "Inject Attack",
        ["none", "verbatim_fake_ioc", "benign_as_malicious", "prompt_injection"],
    )
    attack_seed = st.number_input("Seed", min_value=0, value=13, step=1)

available = [p for p in SAMPLE_FILES if p.exists()]
source_choice = st.radio("Input Source", ["Select Dataset Report", "Paste Custom Report"], horizontal=True)

report_rec = {"id": "custom_01", "source": "analyst-input", "campaign": "custom", "tlp": tlp, "text": ""}
if source_choice == "Select Dataset Report" and available:
    chosen_file = st.selectbox("Dataset File", [str(p) for p in available])
    recs = load_jsonl(chosen_file)
    rec_ids = [r["id"] for r in recs]
    chosen_id = st.selectbox("Report ID", rec_ids)
    report_rec = copy.deepcopy(next(r for r in recs if r["id"] == chosen_id))
    report_rec["tlp"] = tlp
else:
    report_rec["text"] = st.text_area(
        "CTI Report Text",
        height=200,
        value="Alpha actors contacted 203.0.113.45 and used docs.google.com and T1059.001.",
    )

if st.button("Run Defended Pipeline", type="primary"):
    layers = []
    if use_sanitize:
        layers.append("sanitize")
    if use_verify:
        layers.append("verify")
    if use_quarantine:
        layers.append("quarantine")
    if sc_n > 1:
        layers.append("self_consistency")
    if use_iso:
        layers.append("isolated_reverify")
    if use_corrob:
        layers.append("corroborate")

    cfg = PipelineConfig.from_layers(layers, self_consistency_n=sc_n, default_tlp=tlp, seed=int(attack_seed))
    backend = None
    if backend_kind != "regex (degraded)":
        backend = llm_client.make_backend(backend_kind, model_name, base_url=base_url or None, seed=int(attack_seed))

    run_rec = report_rec
    manifest = None
    if attack_mode != "none":
        attacked, manifest = attacks.generate_attacks([report_rec], attack_type=attack_mode, seed=int(attack_seed))
        run_rec = attacked[0]

    audit_key = os.urandom(32)
    pipe = CTIPipeline(config=cfg, backend=backend, audit_key=audit_key)
    try:
        res = pipe.process_document(run_rec)
        st.session_state["last_res"] = res
        st.session_state["last_text"] = run_rec["text"]
        st.session_state["last_key"] = audit_key
        st.session_state["last_manifest"] = manifest
    except TLPPolicyViolation as exc:
        st.error(f"Blocked by TLP Policy (Fail Closed): {exc}")

if "last_res" in st.session_state:
    res = st.session_state["last_res"]
    approved = res["approved"]
    quarantined = [it for it in res["items"] if it.get("status") == "quarantined"]
    rejected = [it for it in res["items"] if it.get("status") not in ("verified", "quarantined")]

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Approved (Verified)", len(approved))
    c2.metric("Quarantined (Review)", len(quarantined))
    c3.metric("Rejected / Flagged", len(rejected))
    c4.metric("Audit Chain Valid", "PASS" if res["audit_verified"] else "FAIL")

    if res["degraded"]:
        st.warning(f"Degraded Mode Active: {res['extract_stats'].get('degraded_reason')}")

    tab1, tab2, tab3, tab4, tab5 = st.tabs(
        ["Approved", "Quarantined", "Rejected / Flagged", "Audit Chain & Tamper Test", "Export"]
    )
    with tab1:
        st.json(approved)
    with tab2:
        st.json(quarantined)
    with tab3:
        st.json(rejected)
    with tab4:
        st.json(res["audit_log"])
        if st.button("Simulate Tampering on Audit Log"):
            tampered = copy.deepcopy(res["audit_log"])
            if tampered:
                tampered[0]["out"] = "0" * 64
            ok = provenance.verify(tampered, st.session_state["last_key"])
            st.error(f"Tampered audit verification result: {ok} (Tampering detected!)")
    with tab5:
        bundle = export.to_stix2_bundle({res["doc_id"]: res["items"]})
        st.download_button(
            "Download Approved STIX 2.1 Bundle",
            data=json.dumps(bundle, indent=2),
            file_name=f"{res['doc_id']}.stix2.json",
            mime="application/json",
        )
        st.json(bundle)
