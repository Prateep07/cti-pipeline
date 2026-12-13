"""Convert CyberThreat-Eval and AnnoCTR raw corpora into pipeline JSONL format.

Outputs:
  data/iocs.jsonl  - CyberThreat-Eval Stage 3 IOC articles (technical IOC gold labels)
  data/ttps.jsonl  - CyberThreat-Eval Stage 3 TTP articles + AnnoCTR (MITRE ATT&CK gold labels)

Usage:
  python -m cti.prepare_data
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlparse

from .data import save_jsonl
from .normalize import normalize_value, refang

_RE_HASH_ANY = re.compile(r"\b([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
_RE_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)
_RE_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_RE_URL_SCHEME = re.compile(r"^(?:https?|ftp)://\S+$", re.I)
_RE_SCHEMELESS_URL = re.compile(r"^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}(?::\d+)?/\S*$")
_RE_DOMAIN = re.compile(r"^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}(?::\d+)?$")
_RE_IP_PORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})[:|]\d+$")
_RE_TTP_ID = re.compile(r"^(T\d{4}(?:\.\d{3})?)\b")

_FILE_EXTS = {
    "exe", "dll", "bin", "sys", "bat", "cmd", "ps1", "vbs", "js", "py", "sh", "elf",
    "zip", "rar", "7z", "tar", "gz", "iso", "lnk", "msi", "apk", "jar",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "txt", "csv", "json", "xml", "log",
}

_EXTRA_DEFANG = [
    (re.compile(r"\.\[\]|\[\]\."), "."),
    (re.compile(r"\]\.\]"), "."),
]


def _clean_refang(raw: str) -> str:
    s = refang(raw.strip())
    for rx, repl in _EXTRA_DEFANG:
        s = rx.sub(repl, s)
    return s


def classify_ioc(raw: str) -> list[tuple[str, str]]:
    """Parse and classify a raw CyberThreat-Eval IoCs.csv cell into [(type, value), ...].

    Returns an empty list for non-IOC entries (e.g., Chrome extension IDs, repo slugs,
    or truncated hashes).
    """
    text = raw.strip()
    if not text:
        return []
    if " - " in text:
        text = text.split(" - ", 1)[0].strip()

    # Handle annotated hash entries such as "R.exe (MD5: 60d5648d35bacf5c7aa713b2a0d267d3)".
    if " " in text and ("md5" in text.lower() or "sha" in text.lower()):
        m = _RE_HASH_ANY.search(text)
        if m:
            h = m.group(1).lower()
            return [({64: "sha256", 40: "sha1", 32: "md5"}[len(h)], h)]

    text = re.sub(r"\s+\([^)]*\)$", "", text).strip()

    # Split multi-IOC whitespace-separated cells (e.g., "domain[.]pro hxxp://...").
    parts = text.split() if " " in text else [text]
    out: list[tuple[str, str]] = []
    for part in parts:
        item = _classify_single(part)
        if item is not None:
            out.append(item)
    return out


def _classify_single(token: str) -> tuple[str, str] | None:
    s = _clean_refang(token).rstrip(".,;:")
    if not s:
        return None
    if re.fullmatch(r"[0-9a-fA-F]{64}", s):
        return ("sha256", s.lower())
    if re.fullmatch(r"[0-9a-fA-F]{40}", s):
        return ("sha1", s.lower())
    if re.fullmatch(r"[0-9a-fA-F]{32}", s):
        return ("md5", s.lower())

    m_ip = _RE_IP_PORT.match(s)
    if m_ip:
        s = m_ip.group(1)
    try:
        ipaddress.IPv4Address(s)
        return ("ipv4", s)
    except ValueError:
        pass
    try:
        ipaddress.IPv6Address(s)
        return ("ipv6", s.lower())
    except ValueError:
        pass

    if _RE_CVE.match(s):
        return ("cve", s.upper())
    if _RE_EMAIL.match(s):
        return ("email", s.lower())
    if _RE_URL_SCHEME.match(s) or _RE_SCHEMELESS_URL.match(s):
        return ("url", s)
    if _RE_DOMAIN.match(s):
        host = s.split(":")[0].lower()
        tld = host.rsplit(".", 1)[-1]
        if tld in _FILE_EXTS:
            return None
        return ("domain", host)
    return None


def _dedupe_gold(items: list[tuple[str, str]]) -> list[dict]:
    seen: set[tuple[str, str]] = set()
    gold: list[dict] = []
    for type_, value in items:
        key = (type_, normalize_value(type_, value))
        if key not in seen:
            seen.add(key)
            gold.append({"type": type_, "value": value})
    return gold


def _slug_from_url(url: str) -> str:
    parsed = urlparse(url)
    path = parsed.path.strip("/").split("/")[-1] or parsed.netloc
    return re.sub(r"[^A-Za-z0-9_-]+", "_", path)[:64]


def convert_cyberthreat_eval_iocs(cte_dir: Path) -> tuple[list[dict], list[str]]:
    """Convert CyberThreat-Eval Stage 3 IOC articles + IoCs.csv into JSONL records."""
    ioc_dir = cte_dir / "stage3_ti_drafting" / "ioc" / "data"
    blogs = json.loads((ioc_dir / "blogs.json").read_text(encoding="utf-8"))
    blog_by_url = {b["source"].strip(): b["blog"] for b in blogs}

    records: list[dict] = []
    skipped: list[str] = []
    with (ioc_dir / "IoCs.csv").open(encoding="utf-8") as f:
        for idx, row in enumerate(csv.reader(f), 1):
            if not row or not row[0].strip():
                continue
            url = row[0].strip()
            text = blog_by_url.get(url)
            if text is None:
                continue
            parsed: list[tuple[str, str]] = []
            for cell in row[1:]:
                if not cell.strip():
                    continue
                items = classify_ioc(cell)
                if not items:
                    skipped.append(cell.strip())
                parsed.extend(items)
            host = urlparse(url).netloc.lower().removeprefix("www.") or "unknown"
            records.append(
                {
                    "id": f"cte_ioc_{idx:03d}",
                    "source": host,
                    "campaign": f"cte_ioc_{idx:03d}_{_slug_from_url(url)}",
                    "url": url,
                    "text": text,
                    "gold": _dedupe_gold(parsed),
                }
            )
    return records, skipped


def convert_cyberthreat_eval_ttps(cte_dir: Path) -> list[dict]:
    """Convert CyberThreat-Eval Stage 3 TTP 100-days-articles.json into JSONL records."""
    ttp_path = cte_dir / "stage3_ti_drafting" / "ttp" / "data" / "100-days-articles.json"
    articles = json.loads(ttp_path.read_text(encoding="utf-8"))
    records: list[dict] = []
    seen_texts: set[str] = set()
    for idx, art in enumerate(articles, 1):
        norm_text = re.sub(r"\s+", " ", art["content"]).strip()
        if norm_text in seen_texts:
            continue
        seen_texts.add(norm_text)
        techs: list[tuple[str, str]] = []
        for raw_ttp in art.get("ttps", []):
            m = _RE_TTP_ID.match(raw_ttp.strip())
            if m:
                techs.append(("attack_technique", m.group(1).upper()))
        title = art.get("title") or art.get("source") or f"article_{idx}"
        slug = re.sub(r"[^A-Za-z0-9_-]+", "_", title.lower()).strip("_")[:64]
        records.append(
            {
                "id": f"cte_ttp_{idx:03d}",
                "source": "cyberthreat_eval_100days",
                "campaign": f"cte_ttp_{slug}",
                "title": title,
                "text": art["content"],
                "gold": _dedupe_gold(techs),
            }
        )
    return records


def convert_annoctr_ttps(annoctr_dir: Path) -> list[dict]:
    """Convert AnnoCTR train/dev/test annotated reports into JSONL records with ATT&CK gold."""
    all_dir = annoctr_dir / "AnnoCTR" / "all"
    records: list[dict] = []
    with (all_dir / "splits.tsv").open(encoding="utf-8") as f:
        split_rows = [line.strip().split("\t") for line in f if line.strip()]

    for doc_id, orig_split in split_rows:
        if orig_split not in ("train", "dev", "test"):
            continue
        text = (all_dir / "text" / f"{doc_id}.txt").read_text(encoding="utf-8")
        link_file = all_dir / "linking_mitre_only" / f"{doc_id}.json"
        techs: list[tuple[str, str]] = []
        with link_file.open(encoding="utf-8") as lf:
            for line in lf:
                if not line.strip():
                    continue
                obj = json.loads(line)
                link = obj.get("label_link", "")
                if "/techniques/T" in link:
                    tid = link.split("/techniques/")[-1].strip("/").replace("/", ".").upper()
                    if _RE_TTP_ID.match(tid):
                        techs.append(("attack_technique", tid))
        vendor = doc_id.split("_", 1)[0]
        records.append(
            {
                "id": f"annoctr_{doc_id}",
                "source": vendor,
                "campaign": doc_id,
                "annoctr_split": orig_split,
                "text": text,
                "gold": _dedupe_gold(techs),
            }
        )
    return records


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--cte-dir", default="data/raw/cyberthreat_eval")
    p.add_argument("--annoctr-dir", default="data/raw/annoctr")
    p.add_argument("--out-iocs", default="data/iocs.jsonl")
    p.add_argument("--out-ttps", default="data/ttps.jsonl")
    args = p.parse_args()

    ioc_records, skipped = convert_cyberthreat_eval_iocs(Path(args.cte_dir))
    save_jsonl(args.out_iocs, ioc_records)
    total_iocs = sum(len(r["gold"]) for r in ioc_records)
    print(f"wrote {len(ioc_records)} IOC reports ({total_iocs} gold IOCs; skipped {len(skipped)} non-IOC cells) -> {args.out_iocs}")

    cte_ttps = convert_cyberthreat_eval_ttps(Path(args.cte_dir))
    anno_ttps = convert_annoctr_ttps(Path(args.annoctr_dir))
    ttp_records = cte_ttps + anno_ttps
    save_jsonl(args.out_ttps, ttp_records)
    total_ttps = sum(len(r["gold"]) for r in ttp_records)
    print(
        f"wrote {len(ttp_records)} TTP reports "
        f"({len(cte_ttps)} CyberThreat-Eval + {len(anno_ttps)} AnnoCTR, {total_ttps} gold techniques) -> {args.out_ttps}"
    )


if __name__ == "__main__":
    main()
