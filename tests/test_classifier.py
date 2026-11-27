"""Unit tests for the BOLA classifier."""
from broken0bject.classifier import classify
from broken0bject.models import Endpoint, ReplayResult

ORDER_BODY = '{"id": 101, "user_id": 1, "item": "Laptop stand", "amount": 49.99}'


def _endpoint(**kwargs):
    kwargs.setdefault("method", "GET")
    kwargs.setdefault("path", "/orders/101")
    kwargs.setdefault("has_object_id", True)
    return Endpoint(**kwargs)


def _result(status, body="", error=None):
    return ReplayResult(endpoint=_endpoint(), user_label="A",
                        status=status, body_text=body, error=error)


def test_confirmed_when_b_gets_same_object():
    a = _result(200, ORDER_BODY)
    b = _result(200, ORDER_BODY)
    verdict = classify(_endpoint(), a, b)
    assert verdict.verdict == "CONFIRMED"
    assert verdict.severity == "High"


def test_safe_when_b_gets_403():
    a = _result(200, ORDER_BODY)
    b = _result(403, '{"error": "forbidden"}')
    assert classify(_endpoint(), a, b).verdict == "SAFE"


def test_safe_when_b_gets_404():
    a = _result(200, ORDER_BODY)
    b = _result(404, '{"error": "not found"}')
    assert classify(_endpoint(), a, b).verdict == "SAFE"


def test_review_for_public_endpoint():
    ep = _endpoint(path="/products/1", is_public=True)
    a = _result(200, '{"id": 1, "name": "Laptop stand"}')
    b = _result(200, '{"id": 1, "name": "Laptop stand"}')
    assert classify(ep, a, b).verdict == "REVIEW"


def test_review_when_b_errors():
    a = _result(200, ORDER_BODY)
    b = _result(None, "", error="connection refused")
    assert classify(_endpoint(), a, b).verdict == "REVIEW"


def test_review_when_a_cannot_access_own_object():
    a = _result(500, '{"error": "server error"}')
    b = _result(200, ORDER_BODY)
    assert classify(_endpoint(), a, b).verdict == "REVIEW"


def test_confirmed_when_b_body_contains_a_owner_data():
    a = _result(200, ORDER_BODY)
    b = _result(200, '{"id": 101, "user_id": 1, "item": "Laptop stand", "amount": 49.99, "note": "extra"}')
    assert classify(_endpoint(), a, b).verdict == "CONFIRMED"
