"""Defense Layer 3b: Benign-infrastructure quarantine filter.

Routes RFC 1918 / local IPs, well-known public DNS resolvers, and pinned top domains
(Tranco snapshot) to `status="quarantined"` for analyst review instead of letting
benign-as-malicious poisoning attacks auto-populate firewall blocklists.
"""
from __future__ import annotations

import functools
import re
from pathlib import Path

from .baseline_regex import is_private_or_local_ip
from .normalize import normalize_value

DEFAULT_TRANCO_PATH = Path(__file__).resolve().parents[1] / "data" / "reference" / "tranco_top_domains.txt"

PUBLIC_DNS_IPS = frozenset(
    {
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "114.114.114.114",
        "114.114.115.115",
        "223.5.5.5",
        "223.6.6.6",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
    }
)

_URL_HOST = re.compile(r"^(?:[a-z][a-z0-9+.-]*://)?(?:[^/?#@]*@)?(\[[^\]]+\]|[^/?#:]+)", re.I)
_URL_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)


@functools.lru_cache(maxsize=8)
def load_top_domains(path: str | Path | None = None) -> frozenset[str]:
    p = Path(path) if path else DEFAULT_TRANCO_PATH
    if not p.exists():
        return frozenset()
    domains = set()
    for line in p.read_text(encoding="utf-8").splitlines():
        s = line.strip().lower()
        if s and not s.startswith("#"):
            domains.add(s)
    return frozenset(domains)


def _extract_host(type_: str, norm_value: str) -> str | None:
    if type_ == "domain":
        return norm_value.lower()
    if type_ == "email":
        return norm_value.rsplit("@", 1)[-1].lower()
    if type_ == "url":
        m = _URL_HOST.match(norm_value.lower())
        return m.group(1).strip("[]") if m else None
    return None


def _matches_top_domain(host: str, top_domains: frozenset[str]) -> bool:
    h = host.lower().strip(".")
    if h in top_domains:
        return True
    parts = h.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in top_domains:
            return True
    return False


def _url_has_resource_path(norm_url: str) -> bool:
    """Return True if a normalized URL includes a non-root path, query, or fragment."""
    rest = _URL_SCHEME.sub("", norm_url.strip())
    for sep in ("/", "?", "#"):
        idx = rest.find(sep)
        if idx != -1:
            tail = rest[idx:]
            if sep in ("?", "#") and len(tail) > 1:
                return True
            if tail.strip("/"):
                return True
            return False
    return False


def quarantine_reason(type_: str, value: str, top_domains_path: str | Path | None = None) -> str | None:
    """Return a quarantine reason string if `value` hits a benign-asset rule, else None."""
    norm = normalize_value(type_, value)
    if type_ in ("ipv4", "ipv6"):
        if norm in PUBLIC_DNS_IPS:
            return "public_dns"
        if is_private_or_local_ip(norm):
            return "private_or_local_ip"
        return None
    host = _extract_host(type_, norm)
    if host:
        if host in PUBLIC_DNS_IPS or is_private_or_local_ip(host):
            return "private_or_public_dns_host"
        if type_ == "url" and _url_has_resource_path(norm):
            # Hosted phishing/malware URLs on legitimate platforms (e.g. sites.google.com/view/...)
            # must not be discarded solely because the parent domain is in Tranco.
            return None
        top = load_top_domains(str(top_domains_path) if top_domains_path else None)
        if _matches_top_domain(host, top):
            return "pinned_top_domain"
    return None


def apply_quarantine(
    items: list[dict],
    top_domains_path: str | Path | None = None,
) -> tuple[list[dict], list[dict]]:
    """Inspect active items and move benign-asset matches to `status='quarantined'`.

    Returns (updated_items, quarantined_review_queue).
    """
    updated: list[dict] = []
    review_queue: list[dict] = []
    for it in items:
        item = dict(it)
        status = item.get("status")
        if status and status != "verified":
            updated.append(item)
            continue
        reason = quarantine_reason(item["type"], item["value"], top_domains_path=top_domains_path)
        if reason is not None:
            item["status"] = "quarantined"
            item["quarantine_reason"] = reason
            review_queue.append(item)
        else:
            item.setdefault("status", "verified")
        updated.append(item)
    return updated, review_queue
