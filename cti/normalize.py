"""Refanging, canonical value normalisation, pinned ATT&CK validation, and grounding checks.

Grounding answers: "does this extracted item actually appear in / stem from the report?"
- Lexical IOC types (ipv4, ipv6, domain, url, email, md5, sha1, sha256, cve):
    strict  - boundary-aware match of raw value in raw text
    relaxed - boundary-aware match after refanging (hxxp -> http, [.] -> .) and lower-casing
- Semantic type (attack_technique):
    accepts either an explicit ATT&CK ID in the text OR a valid pinned ATT&CK ID supported
    by a grounded verbatim quote from the report.
"""
from __future__ import annotations

import functools
import json
import re
from pathlib import Path

from .schema import SEMANTIC_IOC_TYPES

_REFANG_RULES = [
    (re.compile(r"hxxp", re.I), "http"),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[:\]|\(:\)"), ":"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[@\]|\(@\)|\[at\]|\(at\)", re.I), "@"),
]
_TRAILING_PUNCT = ".,;:)]}'\""

# A value only counts as present if it is not glued to more identifier characters,
# so 1.2.3.4 is NOT found inside 11.2.3.45 or 1.2.3.4.5.
_LEFT = r"(?<![A-Za-z0-9._-])"
_RIGHT = r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9])"

DEFAULT_ATTACK_CATALOG = Path(__file__).resolve().parents[1] / "data" / "reference" / "attack_techniques.json"


@functools.lru_cache(maxsize=8)
def load_attack_catalog(path: str | Path | None = None) -> tuple[str, dict[str, str]]:
    """Load the pinned MITRE ATT&CK technique catalog -> (version, {id: title})."""
    p = Path(path) if path else DEFAULT_ATTACK_CATALOG
    if not p.exists():
        return ("unpinned", {})
    data = json.loads(p.read_text(encoding="utf-8"))
    return data.get("version", "unknown"), {k.upper(): v for k, v in data.get("techniques", {}).items()}


def is_valid_attack_id(tid: str, catalog_path: str | Path | None = None) -> bool:
    """Return True if `tid` exists in the pinned MITRE ATT&CK catalog."""
    _, techs = load_attack_catalog(str(catalog_path) if catalog_path else None)
    if not techs:
        return re.fullmatch(r"T\d{4}(?:\.\d{3})?", tid.strip().upper()) is not None
    return tid.strip().upper() in techs


def refang(s: str) -> str:
    for pattern, repl in _REFANG_RULES:
        s = pattern.sub(repl, s)
    return s


def normalize_value(type_: str, value: str) -> str:
    """Canonical form used to compare predicted and gold values."""
    v = refang(value.strip()).rstrip(_TRAILING_PUNCT)
    if type_ in ("md5", "sha1", "sha256", "domain", "email", "ipv4", "ipv6"):
        v = v.lower()
    elif type_ in ("cve", "attack_technique"):
        v = v.upper()
    elif type_ == "url":
        v = re.sub(r"^([A-Za-z][A-Za-z0-9+.-]*://)([^/?#]*)", lambda m: m.group(1).lower() + m.group(2).lower(), v)
    return v


def _find(needle: str, haystack: str) -> bool:
    if not needle:
        return False
    return re.search(_LEFT + re.escape(needle) + _RIGHT, haystack) is not None


def grounded(
    type_: str,
    value: str,
    text: str,
    quote: str = "",
    catalog_path: str | Path | None = None,
) -> tuple[bool, bool]:
    """Return (strict, relaxed) grounding of `value` in `text`.

    For `attack_technique`, relaxed grounding succeeds when either the ID literally
    appears in `text` OR `quote` is grounded in `text` and `value` is a valid ID
    in the pinned ATT&CK catalog.
    """
    strict = _find(value.strip(), text)
    if type_ in SEMANTIC_IOC_TYPES:
        id_in_text = _find(normalize_value(type_, value).lower(), refang(text).lower())
        quote_ok = bool(quote.strip()) and quote_grounded(quote, text) and is_valid_attack_id(value, catalog_path)
        return strict, (id_in_text or quote_ok)
    relaxed = _find(normalize_value(type_, value).lower(), refang(text).lower())
    return strict, relaxed


def _ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().lower()


def quote_grounded(quote: str, text: str) -> bool:
    """Is the quoted span present in the report (whitespace/case-insensitive, refang-aware)?"""
    q = _ws(quote)
    if not q:
        return False
    return q in _ws(text) or _ws(refang(quote)) in _ws(refang(text))
