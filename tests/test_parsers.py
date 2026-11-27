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
        # Phase 2 (BOPLA writes)
        "PATCH /users/1",
        "PUT /orders/101",
    }


def test_openapi_write_bodies_from_examples():
    endpoints = parse_spec(EXAMPLES / "demo-openapi.yaml")
    by_label = {e.label: e for e in endpoints}
    assert by_label["PUT /orders/101"].body == {"status": "shipped"}
    assert by_label["PATCH /users/1"].body == {"role": "admin"}


def test_openapi_write_body_from_schema(tmp_path):
    # No example in the spec: the body is built from the schema so the
    # write can still be replayed in Phase 2.
    spec = tmp_path / "schema-spec.yaml"
    spec.write_text(
        "openapi: 3.0.3\ninfo:\n  title: t\n  version: '1.0'\npaths:\n"
        "  /orders/{orderId}:\n    put:\n"
        "      parameters:\n"
        "        - {name: orderId, in: path, schema: {type: integer}}\n"
        "      requestBody:\n        content:\n          application/json:\n"
        "            schema:\n              type: object\n"
        "              properties:\n"
        "                status: {type: string}\n"
        "                amount: {type: number}\n"
        "      responses: {'200': {description: ok}}\n",
        encoding="utf-8",
    )
    endpoints = parse_spec(spec)
    assert len(endpoints) == 1
    assert endpoints[0].label == "PUT /orders/101"
    assert endpoints[0].body == {"status": "broken0bject-test", "amount": 1.0}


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
