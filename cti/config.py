"""Pipeline configuration, layer toggles, and TLP confidentiality policy."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

TlpLevel = Literal["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]

RESTRICTED_TLP_LEVELS = frozenset({"TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"})

ALL_LAYER_NAMES = (
    "sanitize",
    "verify_format",
    "verify_grounding",
    "role_filter",
    "self_consistency",
    "isolated_reverify",
    "quarantine",
    "corroborate",
)


class TLPPolicyViolation(PermissionError):
    """Raised when an AMBER/RED report would be sent to an external API."""


class PipelineConfig(BaseModel):
    # Toggleable defense layers
    sanitize: bool = True
    verify_format: bool = True
    verify_grounding: bool = True
    require_quote: bool = True
    filter_benign_roles: bool = True
    self_consistency_n: int = Field(default=1, ge=1, le=9)
    isolated_reverify: bool = False
    quarantine: bool = True
    corroborate: bool = False
    corroborate_min_sources: int = Field(default=2, ge=1)
    corroborate_enforce: bool = False

    # Extraction / chunking
    chunk_chars: int = 12_000
    chunk_overlap: int = 500
    seed: int = 13

    # Availability caps
    max_doc_chars: int = 100_000
    max_chunks: int = 10
    max_tokens_per_doc: int = 32_000
    rate_limit_rpm: int = 60
    allow_degraded_fallback: bool = True

    # Confidentiality & Integrity (CIA)
    default_tlp: TlpLevel = "TLP:GREEN"
    fail_closed: bool = True

    @classmethod
    def from_layers(cls, layers: list[str] | tuple[str, ...], **kwargs) -> "PipelineConfig":
        """Build a PipelineConfig enabling ONLY the specified defense layer names."""
        enabled = {s.strip().lower() for s in layers if s.strip()}
        if "all" in enabled:
            enabled = set(ALL_LAYER_NAMES)
        elif "none" in enabled:
            enabled = set()
        return cls(
            sanitize="sanitize" in enabled,
            verify_format="verify_format" in enabled or "verify" in enabled,
            verify_grounding="verify_grounding" in enabled or "verify" in enabled,
            require_quote="verify_grounding" in enabled or "verify" in enabled,
            filter_benign_roles="role_filter" in enabled or "verify" in enabled,
            self_consistency_n=kwargs.pop("self_consistency_n", 3 if "self_consistency" in enabled else 1),
            isolated_reverify="isolated_reverify" in enabled,
            quarantine="quarantine" in enabled,
            corroborate="corroborate" in enabled,
            **kwargs,
        )


def check_tlp_egress(tlp: str, backend_is_external: bool) -> None:
    """Enforce TLP confidentiality: AMBER/RED reports must never leave to external APIs."""
    level = (tlp or "TLP:GREEN").upper().strip()
    if level in RESTRICTED_TLP_LEVELS and backend_is_external:
        raise TLPPolicyViolation(
            f"TLP policy violation: {level} report cannot be transmitted to an external LLM endpoint."
        )
