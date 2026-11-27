"""Response differ: compare A vs B bodies, ignoring volatile fields.

Volatile values (timestamps, UUIDs, request IDs) are normalised away
so two responses for the same object compare equal even when the
server stamps each response differently. Real data differences —
a different owner, amount, email — are *not* ignored.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

IGNORED_KEYS = {
    "timestamp", "created_at", "updated_at", "createdat", "updatedat",
    "date", "time", "datetime", "request_id", "requestid", "trace_id",
    "traceid", "correlation_id", "correlationid", "nonce", "etag",
    "last_seen", "fetched_at",
}

_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_ISO_TS_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)


def _normalise_string(value: str) -> str:
    value = _ISO_TS_RE.sub("<timestamp>", value)
    value = _UUID_RE.sub("<uuid>", value)
    return value


def normalise(value: Any) -> Any:
    """Recursively normalise a parsed JSON value."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if key.lower() in IGNORED_KEYS:
                out[key] = "<ignored>"
            else:
                out[key] = normalise(item)
        return out
    if isinstance(value, list):
        return [normalise(item) for item in value]
    if isinstance(value, str):
        return _normalise_string(value)
    return value


def normalise_body(body_text: str) -> Any:
    """Parse JSON if possible and normalise it, else normalise raw text."""
    if not body_text:
        return ""
    try:
        return normalise(json.loads(body_text))
    except (json.JSONDecodeError, ValueError):
        return _normalise_string(body_text.strip())


@dataclass
class DiffResult:
    equal: bool
    diff_keys: list[str] = field(default_factory=list)
    summary: str = ""


def compare(a_text: str, b_text: str) -> DiffResult:
    """Compare two response bodies after normalisation."""
    a = normalise_body(a_text)
    b = normalise_body(b_text)
    if a == b:
        return DiffResult(equal=True, summary="Bodies identical after normalisation.")

    diff_keys: list[str] = []
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b)):
            if a.get(key) != b.get(key):
                diff_keys.append(str(key))
    elif isinstance(a, list) and isinstance(b, list):
        diff_keys = ["<list items differ>"]
    else:
        diff_keys = ["<body differs>"]

    return DiffResult(
        equal=False,
        diff_keys=diff_keys,
        summary=f"Bodies differ in: {', '.join(diff_keys)}" if diff_keys else "Bodies differ.",
    )


def body_contains_owner(body_text: str, owner_markers: list[str]) -> bool:
    """True if the body contains any of the owner's identifying values.

    Used to catch the case where B's response differs from A's but
    still contains A's private data (e.g. A's user_id / email).
    """
    if not body_text or not owner_markers:
        return False
    haystack = body_text.lower()
    return any(
        marker and str(marker).lower() in haystack for marker in owner_markers
    )


def owner_markers_from_body(body_text: str) -> list[str]:
    """Extract likely owner identifiers from A's response body."""
    markers: list[str] = []
    try:
        data = json.loads(body_text)
    except (json.JSONDecodeError, ValueError):
        return markers
    if isinstance(data, dict):
        for key in ("user_id", "owner_id", "userId", "ownerId", "email", "username"):
            if data.get(key) is not None:
                markers.append(str(data[key]))
        # Nested owner object, e.g. {"owner": {"id": 1, "email": ...}}
        owner = data.get("owner")
        if isinstance(owner, dict):
            for key in ("id", "email", "username"):
                if owner.get(key) is not None:
                    markers.append(str(owner[key]))
    return markers
