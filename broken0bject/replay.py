"""Two-user replay engine.

Fires each endpoint as User A, then replays it byte-for-byte as
User B — same path, same query, same body; only the Authorization
token is swapped. Read-only by default: non-GET methods are skipped
unless --allow-write is given, and DELETE is never fired.
"""
from __future__ import annotations

import json
import shlex
import time
from urllib.parse import urlencode, urljoin, urlparse

import requests

from .models import Endpoint, ReplayResult

READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS"}
WRITE_METHODS = {"POST", "PUT", "PATCH"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def is_localhost(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    return host in LOCAL_HOSTS


def build_url(base_url: str, endpoint: Endpoint) -> str:
    base = base_url.rstrip("/") + "/"
    url = urljoin(base, endpoint.path.lstrip("/"))
    if endpoint.query:
        url += "?" + urlencode(endpoint.query)
    return url


def build_headers(endpoint: Endpoint, token: str | None) -> dict[str, str]:
    headers = dict(endpoint.headers)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def curl_command(endpoint: Endpoint, base_url: str, token: str | None,
                 user_label: str = "A") -> str:
    """Reproducible curl for one replay — used in the report.

    The token is NEVER printed: the Authorization header is replaced
    with the placeholder <TOKEN_A> / <TOKEN_B>, and any other
    credential-like header (Cookie, API key, token, secret) is
    replaced with <REDACTED>. Substitute your own token before
    replaying. The live HTTP request in fire() still sends the real
    token via build_headers() — only the printed curl is redacted.
    """
    placeholder = f"<TOKEN_{user_label}>" if user_label in ("A", "B") else "<TOKEN>"
    parts = ["curl", "-s", "-X", endpoint.method, shlex.quote(build_url(base_url, endpoint))]
    for key, value in build_headers(endpoint, token).items():
        lowered = key.lower()
        if lowered == "authorization":
            value = f"Bearer {placeholder}"
        elif lowered in ("cookie", "set-cookie") or any(
            word in lowered for word in ("api-key", "api_key", "apikey", "token", "secret")
        ):
            value = "<REDACTED>"
        parts += ["-H", shlex.quote(f"{key}: {value}")]
    if endpoint.body is not None:
        body = endpoint.body if isinstance(endpoint.body, str) else json.dumps(endpoint.body)
        parts += ["-H", shlex.quote("Content-Type: application/json"),
                  "--data", shlex.quote(body)]
    return " ".join(parts)


def fire(session: requests.Session, endpoint: Endpoint, base_url: str,
         token: str | None, user_label: str, timeout: float) -> ReplayResult:
    url = build_url(base_url, endpoint)
    headers = build_headers(endpoint, token)
    body = endpoint.body
    data = None
    if body is not None:
        data = body if isinstance(body, str) else json.dumps(body)
        headers.setdefault("Content-Type", "application/json")
    started = time.monotonic()
    try:
        response = session.request(
            endpoint.method, url, headers=headers, data=data, timeout=timeout,
        )
        return ReplayResult(
            endpoint=endpoint, user_label=user_label,
            status=response.status_code, body_text=response.text,
            headers=dict(response.headers),
            elapsed_ms=(time.monotonic() - started) * 1000,
        )
    except requests.RequestException as exc:
        return ReplayResult(
            endpoint=endpoint, user_label=user_label, error=str(exc),
            elapsed_ms=(time.monotonic() - started) * 1000,
        )


def replay_endpoint(session: requests.Session, endpoint: Endpoint, base_url: str,
                    token_a: str | None, token_b: str | None,
                    timeout: float = 10.0, delay: float = 0.2) -> tuple[ReplayResult, ReplayResult]:
    """Replay one endpoint as A, then as B. Returns (result_a, result_b)."""
    result_a = fire(session, endpoint, base_url, token_a, "A", timeout)
    if delay:
        time.sleep(delay)
    result_b = fire(session, endpoint, base_url, token_b, "B", timeout)
    return result_a, result_b


def verify_endpoint_for(endpoint: Endpoint) -> Endpoint:
    """The GET used to verify a write: same path and query, no body.

    A write to /orders/101 is verified by reading GET /orders/101;
    a write to /users/1 by reading GET /users/1. The read is what
    proves the change persisted — the write's own 2xx is not proof.
    """
    return Endpoint(
        method="GET",
        path=endpoint.path,
        query=dict(endpoint.query),
        headers={"Accept": "application/json"},
        source=f"verify:{endpoint.label}",
        has_object_id=endpoint.has_object_id,
    )


def replay_write(session: requests.Session, endpoint: Endpoint, base_url: str,
                 token_a: str | None, token_b: str | None,
                 timeout: float = 10.0, delay: float = 0.2
                 ) -> tuple[ReplayResult, ReplayResult, ReplayResult]:
    """Three-step write test for one endpoint. Returns (baseline, write, verify).

    1. Baseline: read the object as User A, before the write.
    2. Write: fire the write endpoint as User B (same object ID,
       same body — only the token is swapped).
    3. Verify: read the object again as User A, after the write.

    Only step 2 mutates anything, and it only runs under
    --allow-write in a lab. DELETE is never passed here at all.
    """
    verify_ep = verify_endpoint_for(endpoint)
    baseline_a = fire(session, verify_ep, base_url, token_a, "A", timeout)
    if delay:
        time.sleep(delay)
    write_b = fire(session, endpoint, base_url, token_b, "B", timeout)
    if delay:
        time.sleep(delay)
    verify_a = fire(session, verify_ep, base_url, token_a, "A", timeout)
    return baseline_a, write_b, verify_a
