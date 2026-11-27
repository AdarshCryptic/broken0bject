"""Unit tests for the OpenAPI / Burp / HAR parsers."""
from pathlib import Path

from broken0bject.parsers import parse_spec

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_openapi_extracts_all_endpoints():
    endpoints = parse_spec(EXAMPLES / "demo-openapi.yaml")
    labels = {e.label for e in endpoints}
    assert labels == {
        "GET /users/1",
        "GET /orders/101",
        "GET /orders",
        "GET /invoices",
        "GET /products/1",
    }


def test_openapi_object_id_detection():
    endpoints = parse_spec(EXAMPLES / "demo-openapi.yaml")
    by_label = {e.label: e for e in endpoints}
    assert by_label["GET /users/1"].has_object_id is True
    assert by_label["GET /orders/101"].has_object_id is True
    assert by_label["GET /orders"].has_object_id is True  # ?user_id=
    assert by_label["GET /invoices"].has_object_id is True  # ?invoice=
    assert by_label["GET /products/1"].is_public is True
    assert by_label["GET /users/1"].is_public is False


def test_openapi_query_params_filled():
    endpoints = parse_spec(EXAMPLES / "demo-openapi.yaml")
    by_label = {e.label: e for e in endpoints}
    assert by_label["GET /orders"].query == {"user_id": "1"}
    assert by_label["GET /invoices"].query == {"invoice": "INV-101"}


def test_burp_parser():
    endpoints = parse_spec(EXAMPLES / "demo-burp.xml")
    labels = {e.label for e in endpoints}
    assert labels == {"GET /users/1", "GET /orders/101"}
    assert all(e.has_object_id for e in endpoints)


def test_har_parser():
    endpoints = parse_spec(EXAMPLES / "demo.har")
    labels = {e.label for e in endpoints}
    assert labels == {"GET /users/1", "GET /orders/101", "GET /invoices"}
    by_label = {e.label: e for e in endpoints}
    assert by_label["GET /invoices"].query == {"invoice": "INV-101"}


def test_unsupported_format(tmp_path):
    bad = tmp_path / "spec.txt"
    bad.write_text("hello")
    try:
        parse_spec(bad)
    except ValueError as exc:
        assert "Unsupported spec format" in str(exc)
    else:
        raise AssertionError("expected ValueError for .txt spec")
