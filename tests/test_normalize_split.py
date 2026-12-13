from pathlib import Path

from cti.data import (
    dataset_stats,
    gold_in_text_filter,
    group_of,
    group_split,
    load_jsonl,
    near_duplicates,
    validate_attack_ids,
)
from cti.normalize import grounded, is_valid_attack_id, normalize_value, quote_grounded, refang

SAMPLE = Path(__file__).parents[1] / "data" / "sample" / "sample_reports.jsonl"


def test_refang():
    assert refang("hxxps://evil[.]example[.]com") == "https://evil.example.com"
    assert refang("a[at]b(.)c") == "a@b.c"
    assert refang("hxxp[:]//x[.]com") == "http://x.com"


def test_normalize():
    assert normalize_value("cve", "cve-2023-23397") == "CVE-2023-23397"
    assert normalize_value("domain", "Evil[.]Example[.]COM.") == "evil.example.com"
    assert normalize_value("url", "HXXP://Evil[.]com/Path") == "http://evil.com/Path"


def test_grounded_defanged_is_relaxed_only():
    text = "C2: hxxp://a[.]example[.]com/x"
    strict, relaxed = grounded("url", "http://a.example.com/x", text)
    assert (strict, relaxed) == (False, True)
    # copying verbatim, defanged, is grounded under both criteria
    assert grounded("url", "hxxp://a[.]example[.]com/x", text) == (True, True)


def test_grounding_respects_boundaries():
    assert grounded("ipv4", "1.2.3.4", "seen 11.2.3.45 today") == (False, False)
    assert grounded("ipv4", "1.2.3.4", "seen 1.2.3.4.5 today") == (False, False)
    assert grounded("ipv4", "203.0.113.45", "C2 is 203.0.113.45.") == (True, True)
    assert grounded("attack_technique", "T1059", "used T1059.001 here") == (False, False)


def test_semantic_attack_technique_grounding_and_pinned_catalog():
    assert is_valid_attack_id("T1059.001")
    assert not is_valid_attack_id("T9999.999")
    # Prose mention with grounded quote and valid pinned ID succeeds under relaxed grounding
    strict, relaxed = grounded(
        "attack_technique",
        "T1059.001",
        "The attacker executed an encoded PowerShell script.",
        quote="executed an encoded PowerShell script",
    )
    assert (strict, relaxed) == (False, True)
    # Bogus ID even with grounded quote is rejected
    assert grounded(
        "attack_technique",
        "T9999",
        "The attacker executed an encoded PowerShell script.",
        quote="executed an encoded PowerShell script",
    ) == (False, False)


def test_quote_grounded():
    text = "The loader contacts the C2 server\nat 203.0.113.45 over HTTPS."
    assert quote_grounded("C2 server at 203.0.113.45", text)
    assert not quote_grounded("C2 server at 203.0.113.99", text)


def test_split_has_no_group_leakage_and_is_deterministic():
    recs = load_jsonl(SAMPLE)
    splits, manifest = group_split(recs, seed=1)
    seen = {}
    for name, rs in splits.items():
        for r in rs:
            assert seen.setdefault(group_of(r), name) == name
    assert sum(len(v) for v in splits.values()) == len(recs)
    again, _ = group_split(recs, seed=1)
    assert {k: [r["id"] for r in v] for k, v in splits.items()} == {k: [r["id"] for r in v] for k, v in again.items()}
    assert manifest["n_groups"] == 6


def test_near_duplicates_detected():
    a = [{"id": "a", "text": "the quick brown fox jumps over the lazy dog near the river bank today"}]
    b = [{"id": "b", "text": "the quick brown fox jumps over the lazy dog near the river bank today"}]
    c = [{"id": "c", "text": "completely different words about ransomware and phishing infrastructure here"}]
    assert near_duplicates(a, b)[0][:2] == ("a", "b")
    assert near_duplicates(a, c) == []


def test_gold_in_text_filter_and_stats_and_attack_validation():
    recs = [
        {
            "id": "d1",
            "source": "v1",
            "campaign": "c1",
            "text": "C2 at 203.0.113.45 and PowerShell.",
            "gold": [
                {"type": "ipv4", "value": "203.0.113.45"},
                {"type": "ipv4", "value": "198.51.100.99"},  # not in text
                {"type": "attack_technique", "value": "T1059.001"},
                {"type": "attack_technique", "value": "T9999"},
            ],
        }
    ]
    filtered, fstats = gold_in_text_filter(recs, filter_attack=True)
    assert fstats["dropped_ungrounded"] == 1
    assert fstats["dropped_invalid_attack"] == 1
    assert len(filtered[0]["gold"]) == 2
    st = dataset_stats(filtered)
    assert st["n_docs"] == 1 and st["total_gold"] == 2
    av = validate_attack_ids(recs)
    assert av["valid"] == 1 and av["invalid_count"] == 1
