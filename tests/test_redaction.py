"""Redaction tests: reports must never leak tokens or response bodies.

These tests use only fake, clearly-labelled values. No real token,
password, or private data appears in this file.
"""
import json

from broken0bject.classifier import classify
from broken0bject.models import Endpoint, Finding, ReplayResult
from broken0bject.replay import build_headers, curl_command
from broken0bject.reporter import build_json, build_markdown

FAKE_TOKEN_A = "test-token-aaa-111"
FAKE_TOKEN_B = "test-token-bbb-222"
OWNER_BODY = (
    '{"id": 101, "user_id": 1, "email": "alice@example.local", '
    '"item": "Laptop stand"}'
)
OWNER_BODY_EXTRA = (
    '{"id": 101, "user_id": 1, "email": "alice@example.local", '
    '"item": "Laptop stand", "note": "extra"}'
)


def _endpoint(**kwargs):
    kwargs.setdefault("method", "GET")
    kwargs.setdefault("path", "/orders/101")
    kwargs.setdefault("has_object_id", True)
    return Endpoint(**kwargs)


def _result(status, body=""):
    return ReplayResult(endpoint=_endpoint(), user_label="A",
                        status=status, body_text=body)


def _finding(body_a=OWNER_BODY, body_b=OWNER_BODY):
    ep = _endpoint()
    a = _result(200, body_a)
    b = _result(200, body_b)
    return Finding(
        endpoint=ep, result_a=a, result_b=b,
        classification=classify(ep, a, b),
        curl_a=curl_command(ep, "http://127.0.0.1:5000", FAKE_TOKEN_A, user_label="A"),
        curl_b=curl_command(ep, "http://127.0.0.1:5000", FAKE_TOKEN_B, user_label="B"),
    )


def test_curl_command_redacts_tokens():
    ep = _endpoint()
    curl_a = curl_command(ep, "http://127.0.0.1:5000", FAKE_TOKEN_A, user_label="A")
    curl_b = curl_command(ep, "http://127.0.0.1:5000", FAKE_TOKEN_B, user_label="B")
    assert FAKE_TOKEN_A not in curl_a
    assert FAKE_TOKEN_B not in curl_b
    assert "<TOKEN_A>" in curl_a
    assert "<TOKEN_B>" in curl_b


def test_live_request_still_sends_real_token():
    # Only the printed curl is redacted. The live request must still
    # send the real token, or the tool could not test anything.
    ep = _endpoint()
    headers = build_headers(ep, FAKE_TOKEN_A)
    assert headers["Authorization"] == "Bearer " + FAKE_TOKEN_A


def test_curl_command_redacts_other_credential_headers():
    ep = _endpoint(headers={"Cookie": "session=abc123"})
    curl = curl_command(ep, "http://127.0.0.1:5000", FAKE_TOKEN_A, user_label="A")
    assert "session=abc123" not in curl
    assert "<REDACTED>" in curl


def test_json_report_has_no_full_bodies():
    finding = _finding()
    data = build_json([finding], "http://127.0.0.1:5000", "examples/demo-openapi.yaml")
    item = data["findings"][0]
    assert "user_a_body" not in item
    assert "user_b_body" not in item
    assert item["user_a_body_length"] == len(OWNER_BODY)
    assert item["user_b_body_length"] == len(OWNER_BODY)
    assert item["bodies_equal"] is True
    dumped = json.dumps(data)
    assert "alice@example.local" not in dumped
    assert "Laptop stand" not in dumped
    assert FAKE_TOKEN_A not in dumped
    assert "<TOKEN_A>" in dumped


def test_json_report_bodies_equal_false_when_bodies_differ():
    finding = _finding(body_a=OWNER_BODY, body_b=OWNER_BODY_EXTRA)
    data = build_json([finding], "http://127.0.0.1:5000", "examples/demo-openapi.yaml")
    item = data["findings"][0]
    assert item["bodies_equal"] is False
    assert item["user_a_body_length"] == len(OWNER_BODY)
    assert item["user_b_body_length"] == len(OWNER_BODY_EXTRA)


def test_markdown_report_has_no_token_or_body():
    finding = _finding(body_a=OWNER_BODY, body_b=OWNER_BODY_EXTRA)
    assert finding.classification.verdict == "CONFIRMED"
    md = build_markdown([finding], "http://127.0.0.1:5000", "examples/demo-openapi.yaml")
    assert FAKE_TOKEN_A not in md
    assert FAKE_TOKEN_B not in md
    assert "alice@example.local" not in md
    assert "Laptop stand" not in md
    assert "<TOKEN_A>" in md
    assert "<TOKEN_B>" in md
    assert "substitute your own token" in md


def test_classifier_reason_has_no_owner_values():
    ep = _endpoint()
    a = _result(200, OWNER_BODY)
    b = _result(200, OWNER_BODY_EXTRA)
    verdict = classify(ep, a, b)
    assert verdict.verdict == "CONFIRMED"
    assert verdict.reason == (
        "User B's response still contains User A's owner data. "
        "This is BOLA / IDOR."
    )
    assert "alice@example.local" not in verdict.reason
