"""CIA Availability Layer: Size, chunk, and token caps, rate limiting, and degraded regex fallback."""
from __future__ import annotations

import time
from collections import deque

from . import baseline_regex
from .baseline_llm import chunk_text
from .normalize import normalize_value, refang


class LimitExceededError(RuntimeError):
    """Raised when a document or batch exceeds configured availability caps and fallback is off."""


class RateLimiter:
    """Simple sliding-window per-minute rate limiter."""

    def __init__(self, max_per_minute: int = 60):
        self.max_per_minute = max_per_minute
        self._timestamps: deque[float] = deque()

    def acquire(self, now: float | None = None) -> float:
        """Record a request, sleeping if the per-minute window is saturated. Returns sleep seconds."""
        if self.max_per_minute <= 0:
            return 0.0
        t = now if now is not None else time.monotonic()
        while self._timestamps and t - self._timestamps[0] >= 60.0:
            self._timestamps.popleft()
        slept = 0.0
        if len(self._timestamps) >= self.max_per_minute:
            wait = 60.0 - (t - self._timestamps[0])
            if wait > 0:
                time.sleep(wait)
                slept = wait
                t = time.monotonic()
            while self._timestamps and t - self._timestamps[0] >= 60.0:
                self._timestamps.popleft()
        self._timestamps.append(t)
        return slept


def estimate_tokens(text: str) -> int:
    """Conservative ~4 chars/token estimate without external tokenizer dependency."""
    return max(1, (len(text) + 3) // 4) if text else 0


def check_limits(
    text: str,
    max_doc_chars: int = 100_000,
    max_chunks: int = 10,
    max_tokens_per_doc: int = 32_000,
    chunk_chars: int = 12_000,
    overlap: int = 500,
) -> tuple[bool, str | None, dict]:
    """Check document length, chunk count, and estimated token budget."""
    n_chars = len(text)
    est_tokens = estimate_tokens(text)
    n_chunks = len(chunk_text(text, max_chars=chunk_chars, overlap=overlap)) if text else 0
    stats = {"chars": n_chars, "est_tokens": est_tokens, "chunks": n_chunks}
    if n_chars > max_doc_chars:
        return False, f"doc_chars_exceeded:{n_chars}>{max_doc_chars}", stats
    if est_tokens > max_tokens_per_doc:
        return False, f"doc_tokens_exceeded:{est_tokens}>{max_tokens_per_doc}", stats
    if n_chunks > max_chunks:
        return False, f"doc_chunks_exceeded:{n_chunks}>{max_chunks}", stats
    return True, None, stats


def _extract_quote_snippet(text: str, type_: str, value: str, window: int = 40) -> str:
    """Return a short verbatim snippet from `text` containing `value` (or its refanged form)."""
    for needle in (value.strip(), normalize_value(type_, value)):
        if not needle:
            continue
        idx = text.lower().find(needle.lower())
        if idx != -1:
            start = max(0, idx - window)
            end = min(len(text), idx + len(needle) + window)
            return text[start:end].strip()
    ref_text = refang(text)
    norm = normalize_value(type_, value)
    idx = ref_text.lower().find(norm.lower())
    if idx != -1:
        for line in text.splitlines():
            if norm.lower() in refang(line).lower():
                return line.strip()[:160]
    return ""


def degraded_regex_extract(text: str, reason: str) -> tuple[list[dict], dict]:
    """Run bounded regex fallback when LLM execution is unavailable or capped.

    Explicitly marks output metadata with `degraded=True` so degraded runs are never
    mistaken for normal LLM extraction results.
    """
    items, backend = baseline_regex.extract(text, backend="auto")
    tagged = []
    for it in items:
        copy_it = dict(it)
        copy_it["degraded"] = True
        if not copy_it.get("quote"):
            copy_it["quote"] = _extract_quote_snippet(text, copy_it["type"], copy_it["value"])
        tagged.append(copy_it)
    meta = {
        "degraded": True,
        "degraded_reason": reason,
        "regex_backend": backend,
        "n_items": len(tagged),
    }
    return tagged, meta
