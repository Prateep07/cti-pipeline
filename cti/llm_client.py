"""Model client wrappers for Ollama, vLLM (OpenAI-compatible API), and Anthropic.

Enforces schema-constrained output, temperature=0.0, fixed seed, request timeouts,
exponential-backoff retries, and model name/digest tracking for reproducibility.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse


def is_local_endpoint(base_url: str | None) -> bool:
    """Return True if `base_url` points to a local loopback host (safe for TLP:AMBER/RED)."""
    if not base_url:
        return False
    host = (urlparse(base_url).hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "::1", "0.0.0.0")


def _retry_with_backoff(fn, max_retries: int = 3, backoff_base: float = 1.0):
    last_exc: Exception | None = None
    for attempt in range(max_retries):
        try:
            return fn()
        except Exception as exc:
            last_exc = exc
            if attempt + 1 < max_retries:
                time.sleep(backoff_base * (2**attempt))
    assert last_exc is not None
    raise last_exc


def _fetch_openai_compat_digest(base_url: str, model: str, api_key: str, timeout: float) -> str:
    """Best-effort lookup of served model digest (Ollama /api/show or OpenAI /models)."""
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""
    if origin:
        try:
            req = urllib.request.Request(
                f"{origin}/api/show",
                data=json.dumps({"name": model}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=min(timeout, 3.0)) as resp:
                info = json.loads(resp.read().decode("utf-8"))
                for key in ("digest", "modified_at"):
                    if info.get(key):
                        return str(info[key])
                details = info.get("details") or {}
                if details:
                    return hashlib.sha256(json.dumps(details, sort_keys=True).encode()).hexdigest()[:16]
        except Exception:
            pass
    try:
        req = urllib.request.Request(
            f"{base_url.rstrip('/')}/models",
            headers={"Authorization": f"Bearer {api_key}"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=min(timeout, 3.0)) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            for entry in data.get("data", []):
                if entry.get("id") == model:
                    meta = {k: entry.get(k) for k in ("id", "created", "owned_by", "root") if entry.get(k) is not None}
                    return hashlib.sha256(json.dumps(meta, sort_keys=True).encode()).hexdigest()[:16]
    except Exception:
        pass
    return "unverified:" + hashlib.sha256(f"{base_url}:{model}".encode()).hexdigest()[:12]


class AnthropicBackend:
    is_external = True

    def __init__(
        self,
        model: str,
        temperature: float | None = 0.0,
        max_tokens: int = 4096,
        timeout: float = 60.0,
        max_retries: int = 3,
        backoff_base: float = 1.0,
        seed: int | None = 13,
    ):
        import anthropic

        self.client = anthropic.Anthropic(timeout=timeout)
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.seed = seed
        self.digest = "api:" + hashlib.sha256(model.encode()).hexdigest()[:12]
        self.name = f"anthropic:{model}:t={temperature}"

    def info(self) -> dict:
        return {
            "provider": "anthropic",
            "model": self.model,
            "digest": self.digest,
            "temperature": self.temperature,
            "seed": self.seed,
            "external": self.is_external,
        }

    def complete(self, system: str, user: str, schema: dict, **overrides) -> str:
        temp = overrides.get("temperature", self.temperature)
        kwargs = dict(
            model=self.model,
            max_tokens=self.max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
            tools=[{"name": "record_extraction", "description": "Record the extracted items.", "input_schema": schema}],
            tool_choice={"type": "tool", "name": "record_extraction"},
        )
        if temp is not None:
            kwargs["temperature"] = temp
        resp = _retry_with_backoff(
            lambda: self.client.messages.create(**kwargs),
            max_retries=self.max_retries,
            backoff_base=self.backoff_base,
        )
        for block in resp.content:
            if getattr(block, "type", None) == "tool_use":
                return json.dumps(block.input)
        return ""


class OpenAICompatBackend:
    """OpenAI-compatible client for Ollama, vLLM, or OpenAI servers."""

    def __init__(
        self,
        model: str,
        base_url: str | None = None,
        temperature: float | None = 0.0,
        seed: int | None = 13,
        max_tokens: int = 4096,
        timeout: float = 60.0,
        max_retries: int = 3,
        backoff_base: float = 1.0,
        provider: str = "openai_compat",
        resolve_digest: bool = False,
    ):
        self.provider = provider
        self.base_url = base_url or "http://localhost:8000/v1"
        self.api_key = os.environ.get("OPENAI_API_KEY", "EMPTY")
        self.model = model
        self.temperature = temperature
        self.seed = seed
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.is_external = not is_local_endpoint(self.base_url)
        self.digest = (
            _fetch_openai_compat_digest(self.base_url, self.model, self.api_key, self.timeout)
            if resolve_digest
            else "pinned:" + hashlib.sha256(f"{self.base_url}:{self.model}".encode()).hexdigest()[:12]
        )
        self.name = f"{provider}:{self.base_url}:{model}:t={temperature}:s={seed}"
        self._sdk_client = None
        try:
            from openai import OpenAI

            self._sdk_client = OpenAI(base_url=self.base_url, api_key=self.api_key, timeout=self.timeout)
        except ImportError:
            self._sdk_client = None

    def refresh_digest(self) -> str:
        self.digest = _fetch_openai_compat_digest(self.base_url, self.model, self.api_key, self.timeout)
        return self.digest

    def info(self) -> dict:
        return {
            "provider": self.provider,
            "base_url": self.base_url,
            "model": self.model,
            "digest": self.digest,
            "temperature": self.temperature,
            "seed": self.seed,
            "external": self.is_external,
        }

    def _http_complete(self, payload: dict) -> str:
        url = f"{self.base_url.rstrip('/')}/chat/completions"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        choices = body.get("choices") or []
        if not choices:
            return ""
        return (choices[0].get("message") or {}).get("content") or ""

    def complete(self, system: str, user: str, schema: dict, **overrides) -> str:
        temp = overrides.get("temperature", self.temperature)
        seed = overrides.get("seed", self.seed)
        payload = dict(
            model=self.model,
            max_tokens=self.max_tokens,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            response_format={"type": "json_schema", "json_schema": {"name": "extraction", "schema": schema, "strict": True}},
        )
        if temp is not None:
            payload["temperature"] = temp
        if seed is not None:
            payload["seed"] = seed

        if self._sdk_client is not None:
            resp = _retry_with_backoff(
                lambda: self._sdk_client.chat.completions.create(**payload),
                max_retries=self.max_retries,
                backoff_base=self.backoff_base,
            )
            return resp.choices[0].message.content or ""

        return _retry_with_backoff(
            lambda: self._http_complete(payload),
            max_retries=self.max_retries,
            backoff_base=self.backoff_base,
        )


def make_backend(
    kind: str,
    model: str,
    base_url: str | None = None,
    temperature: float | None = 0.0,
    seed: int | None = 13,
    timeout: float = 60.0,
    max_retries: int = 3,
    resolve_digest: bool = False,
):
    """Create a configured LLM backend (`anthropic`, `openai_compat`, `ollama`, `vllm`)."""
    if kind == "anthropic":
        return AnthropicBackend(model, temperature=temperature, timeout=timeout, max_retries=max_retries, seed=seed)
    if kind in ("openai_compat", "ollama", "vllm"):
        default_url = "http://localhost:11434/v1" if kind == "ollama" else "http://localhost:8000/v1"
        return OpenAICompatBackend(
            model=model,
            base_url=base_url or default_url,
            temperature=temperature,
            seed=seed,
            timeout=timeout,
            max_retries=max_retries,
            provider=kind,
            resolve_digest=resolve_digest,
        )
    raise ValueError(f"unknown backend: {kind}")
