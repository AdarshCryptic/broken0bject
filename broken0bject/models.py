"""Shared data models for broken0bject."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Endpoint:
    """One API endpoint extracted from a spec / Burp export / HAR file."""

    method: str
    path: str  # e.g. /users/1 — placeholders already filled with sample IDs
    query: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    body: Optional[Any] = None
    source: str = ""  # e.g. "openapi:/users/{userId} GET"
    has_object_id: bool = False
    is_public: bool = False
    operation_id: Optional[str] = None

    def __post_init__(self) -> None:
        self.method = self.method.upper()

    @property
    def label(self) -> str:
        return f"{self.method} {self.path}"


@dataclass
class ReplayResult:
    """The outcome of firing one endpoint as one user."""

    endpoint: Endpoint
    user_label: str  # "A" or "B"
    status: Optional[int] = None
    body_text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    error: Optional[str] = None
    skipped_reason: Optional[str] = None


@dataclass
class Classification:
    verdict: str  # CONFIRMED | SAFE | REVIEW
    severity: str  # High | Medium | Info
    reason: str


@dataclass
class Finding:
    endpoint: Endpoint
    result_a: ReplayResult
    result_b: ReplayResult
    classification: Classification
    curl_a: str = ""
    curl_b: str = ""
    # Phase 2 (BOPLA writes): kind is "read" or "write". For a write
    # finding, result_a is the baseline read as User A, result_b is
    # the write fired as User B, and verify is the follow-up read as
    # User A that proves whether B's change persisted. changed_fields
    # lists only field *names* (never values) that B changed.
    kind: str = "read"
    verify: Optional[ReplayResult] = None
    changed_fields: list[str] = field(default_factory=list)
