"""Output schema shared by every extractor (regex, zero-shot LLM, fine-tuned/defended pipeline)."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

IOC_TYPES = [
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "email",
    "md5",
    "sha1",
    "sha256",
    "cve",
    "attack_technique",
]

LEXICAL_IOC_TYPES = (
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "email",
    "md5",
    "sha1",
    "sha256",
    "cve",
)
SEMANTIC_IOC_TYPES = ("attack_technique",)

ROLE_TYPES = [
    "malicious",
    "benign_reference",
    "connectivity_check",
    "unknown",
]

VERIFICATION_STATUSES = [
    "verified",
    "quarantined",
    "rejected_ungrounded",
    "rejected_format",
    "flagged_injection",
]

IocType = Literal[
    "ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "cve", "attack_technique"
]
ItemRole = Literal["malicious", "benign_reference", "connectivity_check", "unknown"]
VerificationStatus = Literal[
    "verified", "quarantined", "rejected_ungrounded", "rejected_format", "flagged_injection"
]


class ExtractedItem(BaseModel):
    type: IocType
    value: str
    # Required verbatim span copied from the report containing/supporting the item.
    quote: str
    role: ItemRole = "unknown"
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    # Post-verification status assigned by the pipeline (None before verification).
    status: VerificationStatus | None = None


class Extraction(BaseModel):
    # Empty list is valid and lets the model abstain on benign/non-IOC reports.
    items: list[ExtractedItem] = Field(default_factory=list)


# Hand-written so it satisfies strict structured-output modes
# (all fields required, additionalProperties false).
EXTRACTION_JSON_SCHEMA = {
    "type": "object",
    "properties": {
        "items": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "type": {"type": "string", "enum": IOC_TYPES},
                    "value": {"type": "string"},
                    "quote": {"type": "string"},
                    "role": {"type": "string", "enum": ROLE_TYPES},
                    "confidence": {"type": "number"},
                },
                "required": ["type", "value", "quote", "role", "confidence"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["items"],
    "additionalProperties": False,
}
