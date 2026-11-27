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


def changed_write_fields(write_body: Any, baseline_text: str,
                         verify_text: str) -> list[str]:
    """Field names a write actually changed, proved by a follow-up read.

    Compares the follow-up read (verify) against the baseline read
    taken before the write. A field counts as changed only when its
    value in the verify body matches the value the write sent AND
    differs from the baseline value — so a value that was already
    there before the write is never counted. Returns field *names*
    only; values are never returned, so the result is safe to put
    in a report.

    Non-JSON write bodies fall back to a substring check: the body
    counts as persisted when it appears in the verify body but not
    in the baseline body.
    """
    if write_body is None:
        return []
    if isinstance(write_body, str):
        try:
            write_data = json.loads(write_body)
        except (json.JSONDecodeError, ValueError):
            body = write_body.strip()
            if body and body in (verify_text or "") and body not in (baseline_text or ""):
                return ["<body>"]
            return []
    else:
        write_data = write_body
    if not isinstance(write_data, dict):
        return []
    try:
        baseline_data = json.loads(baseline_text or "")
    except (json.JSONDecodeError, ValueError):
        baseline_data = {}
    try:
        verify_data = json.loads(verify_text or "")
    except (json.JSONDecodeError, ValueError):
        verify_data = {}
    if not isinstance(baseline_data, dict):
        baseline_data = {}
    if not isinstance(verify_data, dict):
        verify_data = {}
    changed: list[str] = []
    for key, value in write_data.items():
        if key not in verify_data:
            continue
        if normalise(verify_data[key]) == normalise(value) and normalise(
            baseline_data.get(key)
        ) != normalise(value):
            changed.append(str(key))
    return changed
