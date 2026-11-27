"""Classifier: turn an A/B replay pair into a verdict.

Rules (Phase 1, documented in README):
- B gets 403 / 404 / 401  -> SAFE. The server refused B, as it should.
- B gets 200 on an object-ID endpoint and the body is the same as
  A's (after normalisation) -> CONFIRMED BOLA. B accessed A's object.
  Public endpoints (marked x-broken0bject-public in the spec) are the
  exception: identical public data is REVIEW, not CONFIRMED.
- B gets 200 and the body still contains A's owner markers
  (user_id / email) even though it differs -> CONFIRMED.
- Anything else (A could not access its own object, B got 500,
  B errored, non-object endpoint with identical public data)
  -> REVIEW. A human must look at it.
"""
from __future__ import annotations

from .differ import body_contains_owner, compare, owner_markers_from_body
from .models import Classification, Endpoint, ReplayResult


def classify(endpoint: Endpoint, a: ReplayResult, b: ReplayResult) -> Classification:
    if b.error:
        return Classification(
            "REVIEW", "Medium",
            f"Request as User B failed ({b.error}); could not determine access.",
        )
    if a.error or a.status is None:
        return Classification(
            "REVIEW", "Medium",
            "Request as User A failed; could not establish A's baseline access.",
        )
    if b.status in (401, 403, 404):
        return Classification(
            "SAFE", "Info",
            f"User B was refused with HTTP {b.status} — access control held.",
        )
    if a.status != 200:
        return Classification(
            "REVIEW", "Medium",
            f"User A got HTTP {a.status} on its own object; baseline is unclear.",
        )
    if b.status != 200:
        return Classification(
            "REVIEW", "Medium",
            f"User B got HTTP {b.status}; unclear whether access was granted.",
        )

    # Both A and B got 200.
    diff = compare(a.body_text, b.body_text)

    if endpoint.is_public:
        return Classification(
            "REVIEW", "Medium",
            "Endpoint is marked public; identical data for A and B is expected. "
            "Verify the data really is public before closing this.",
        )

    if endpoint.has_object_id:
        if diff.equal and a.body_text.strip():
            return Classification(
                "CONFIRMED", "High",
                "User B received the same object data as User A for "
                "User A's object ID (HTTP 200, bodies identical after "
                "normalisation). This is BOLA / IDOR.",
            )
        markers = owner_markers_from_body(a.body_text)
        if body_contains_owner(b.body_text, markers):
            # Markers are used only for the internal check above.
            # Their values (emails, user IDs) must never reach the
            # report — they are private data.
            return Classification(
                "CONFIRMED", "High",
                "User B's response still contains User A's owner data. "
                "This is BOLA / IDOR.",
            )
        return Classification(
            "REVIEW", "Medium",
            "User B got HTTP 200 but the body differs from A's. "
            f"{diff.summary} Check manually whether B saw A's data.",
        )

    # Non-object endpoint, both 200.
    if diff.equal:
        return Classification(
            "REVIEW", "Medium",
            "Both users got the same response on a non-object endpoint. "
            "Likely public / shared data — verify before closing.",
        )
    return Classification(
        "REVIEW", "Medium",
        f"Both users got HTTP 200 with different bodies. {diff.summary}",
    )
