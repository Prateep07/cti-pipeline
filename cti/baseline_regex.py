"""Regex IOC baseline.

Primary backend: ioc-finder (`pip install ioc-finder`). If it is not installed, a small built-in
regex extractor is used so the pipeline can be tested end to end. The fallback is NOT ioc-finder:
its numbers must not be reported as ioc-finder results, so every results file records the backend
that was actually used.
"""
from __future__ import annotations

import ipaddress
import re

from .normalize import normalize_value, refang

# ioc-finder result key -> our type
_IOC_FINDER_KEYS = {
    "ipv4s": "ipv4",
    "ipv6s": "ipv6",
    "domains": "domain",
    "urls": "url",
    "email_addresses": "email",
    "md5s": "md5",
    "sha1s": "sha1",
    "sha256s": "sha256",
    "cves": "cve",
}

# Explicit private / local / non-routable networks (deliberately excludes RFC 5737 / RFC 3849
# documentation ranges such as 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32
# so synthetic smoke tests remain testable).
_PRIVATE_V4_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_PRIVATE_V6_NETS = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)

_VERSION_PREFIX = re.compile(
    r"(?:\b(?:version|ver|release|rel|build|sdk|firmware|kernel|driver|os|app)\.?\s*|\bv\.?\s*)$",
    re.I,
)
_VERSION_SUFFIX = re.compile(r"^(?:[-_.]?(?:alpha|beta|rc\d*|sp\d+)|\.\d+)", re.I)


def is_private_or_local_ip(value: str) -> bool:
    """Return True for RFC 1918, loopback, link-local, CGNAT, or multicast IPs."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    nets = _PRIVATE_V4_NETS if ip.version == 4 else _PRIVATE_V6_NETS
    return any(ip in net for net in nets)


def is_version_number_in_text(ip_str: str, text: str) -> bool:
    """Return True if every occurrence of `ip_str` in `text` is formatted as a version number."""
    matches = list(re.finditer(rf"(?<![\w.]){re.escape(ip_str)}(?![\w])", text))
    if not matches:
        return False
    for m in matches:
        prefix = text[max(0, m.start() - 24) : m.start()]
        suffix = text[m.end() : m.end() + 16]
        if not (_VERSION_PREFIX.search(prefix) or _VERSION_SUFFIX.match(suffix)):
            return False
    return True


def _filter_items(items: list[dict], refanged_text: str) -> list[dict]:
    kept: list[dict] = []
    for it in items:
        t, v = it["type"], it["value"]
        if t in ("ipv4", "ipv6") and is_private_or_local_ip(v):
            continue
        if t == "ipv4" and is_version_number_in_text(v, refanged_text):
            continue
        kept.append(it)
    return _dedupe(kept)


def ioc_finder_available() -> bool:
    try:
        import ioc_finder  # noqa: F401

        return True
    except ImportError:
        return False


def ioc_finder_version() -> str | None:
    try:
        from importlib.metadata import version

        return version("ioc-finder")
    except Exception:
        return None


def _dedupe(items: list[dict]) -> list[dict]:
    seen, out = set(), []
    for it in items:
        k = (it["type"], normalize_value(it["type"], it["value"]))
        if k not in seen:
            seen.add(k)
            out.append(it)
    return out


def _flatten(x) -> list[str]:
    if isinstance(x, dict):
        return [v for vals in x.values() for v in _flatten(vals)]
    if isinstance(x, (list, tuple, set)):
        return [v for vals in x for v in _flatten(vals)]
    return [str(x)] if x else []


def _extract_ioc_finder(text: str) -> list[dict]:
    from ioc_finder import find_iocs

    included = [*_IOC_FINDER_KEYS.keys(), "attack_techniques"]
    res = find_iocs(text, included_ioc_types=included)
    items = []
    for key, type_ in _IOC_FINDER_KEYS.items():
        for v in _flatten(res.get(key, [])):
            items.append({"type": type_, "value": v, "quote": "", "role": "unknown", "confidence": 1.0})
    for v in _flatten(res.get("attack_techniques", [])):
        items.append({"type": "attack_technique", "value": v, "quote": "", "role": "unknown", "confidence": 1.0})
    return _filter_items(items, refang(text))


# ---------------------------------------------------------------- built-in fallback
_TLDS = {
    "com", "net", "org", "io", "info", "biz", "co", "ru", "cn", "de", "uk", "us", "xyz", "top",
    "site", "online", "club", "cc", "tk", "ml", "ga", "cf", "gq", "in", "fr", "nl", "br", "jp",
    "kr", "eu", "me", "tv", "su", "ir", "ua", "cfd", "icu", "homes", "blog", "shop", "live",
    "store", "press", "bond", "digital", "pro", "exposed", "asia", "supply", "today", "tech",
}
_RE_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"')\]]+", re.I)
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RE_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_RE_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_RE_DOMAIN = re.compile(
    r"(?<![\w@.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24})(?![\w-])"
)
_RE_HASH = {
    "sha256": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])"),
    "sha1": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])"),
    "md5": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])"),
}
_RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_RE_TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def _extract_fallback(text: str) -> list[dict]:
    t = refang(text)
    items: list[dict] = []

    def add(type_: str, value: str) -> None:
        items.append({"type": type_, "value": value, "quote": "", "role": "unknown", "confidence": 1.0})

    for m in _RE_URL.finditer(t):
        add("url", m.group(0).rstrip(".,;:"))
    for m in _RE_EMAIL.finditer(t):
        add("email", m.group(0))
    for m in _RE_IPV4.finditer(t):
        try:
            ipaddress.IPv4Address(m.group(0))
            add("ipv4", m.group(0))
        except ValueError:
            pass
    for m in _RE_IPV6.finditer(t):
        try:
            ipaddress.IPv6Address(m.group(0))
            add("ipv6", m.group(0))
        except ValueError:
            pass
    for m in _RE_DOMAIN.finditer(t):
        if m.group(1).lower() in _TLDS:
            add("domain", m.group(0))
    for type_, rx in _RE_HASH.items():
        for m in rx.finditer(t):
            add(type_, m.group(0))
    for m in _RE_CVE.finditer(t):
        add("cve", m.group(0))
    for m in _RE_TECH.finditer(t):
        add("attack_technique", m.group(0))
    return _filter_items(items, t)


def extract(text: str, backend: str = "auto") -> tuple[list[dict], str]:
    """Return (items, backend_used). backend: auto | ioc_finder | fallback."""
    if backend == "ioc_finder" or (backend == "auto" and ioc_finder_available()):
        if not ioc_finder_available():
            raise RuntimeError("ioc-finder requested but not installed: pip install ioc-finder")
        return _extract_ioc_finder(text), "ioc_finder"
    return _extract_fallback(text), "fallback"
