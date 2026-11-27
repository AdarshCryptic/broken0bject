"""Phase 2 (BOPLA) tests: write replay, classifier, safety guards.

Unit tests use a fake in-memory session; the live tests run the real
Flask demo API on 127.0.0.1 in a background thread. Only fake,
clearly-labelled values appear here — no real token, password, or
private data.
"""
import copy
import importlib.util
import json
import threading
from pathlib import Path
from urllib.parse import urlparse

import pytest

from broken0bject.classifier import classify_write
from broken0bject.cli import main
from broken0bject.differ import changed_write_fields
from broken0bject.models import Endpoint, ReplayResult
from broken0bject.replay import replay_write, verify_endpoint_for

ROOT = Path(__file__).resolve().parent.parent
FAKE_TOKEN_A = "test-token-aaa-111"
FAKE_TOKEN_B = "test-token-bbb-222"
ALICE_TOKEN = "broken0bject-alice-token"
BOB_TOKEN = "broken0bject-bob-token"

ORDER_BASELINE = (
    '{"id": 101, "user_id": 1, "item": "Laptop stand", '
    '"amount": 49.99, "status": "processing"}'
)
ORDER_SHIPPED = (
    '{"id": 101, "user_id": 1, "item": "Laptop stand", '
    '"amount": 49.99, "status": "shipped"}'
)


def _endpoint(**kwargs):
    kwargs.setdefault("method", "PUT")
    kwargs.setdefault("path", "/orders/101")
    kwargs.setdefault("body", {"status": "shipped"})
    kwargs.setdefault("has_object_id", True)
    return Endpoint(**kwargs)


def _result(status, body="", error=None, user_label="A"):
    return ReplayResult(endpoint=_endpoint(), user_label=user_label,
                        status=status, body_text=body, error=error)


# ------------------------------------------------------- differ: persistence

def test_changed_write_fields_detects_changed_field():
    assert changed_write_fields(
        {"status": "shipped"}, ORDER_BASELINE, ORDER_SHIPPED) == ["status"]


def test_changed_write_fields_ignores_value_already_in_baseline():
    # The write "changed" status to the value it already had: no proof.
    assert changed_write_fields(
        {"status": "processing"}, ORDER_BASELINE, ORDER_BASELINE) == []


def test_changed_write_fields_ignores_unchanged_fields():
    assert changed_write_fields(
        {"status": "shipped", "amount": 49.99},
        ORDER_BASELINE, ORDER_SHIPPED) == ["status"]


def test_changed_write_fields_empty_when_nothing_persisted():
    assert changed_write_fields(
        {"status": "shipped"}, ORDER_BASELINE, ORDER_BASELINE) == []


def test_changed_write_fields_none_body():
    assert changed_write_fields(None, ORDER_BASELINE, ORDER_SHIPPED) == []


def test_changed_write_fields_text_body_fallback():
    assert changed_write_fields(
        "shipped", "status: processing", "status: shipped") == ["<body>"]
    assert changed_write_fields(
        "shipped", "status: shipped", "status: shipped") == []


# ------------------------------------------------------- classifier: writes

def test_classify_write_confirmed_when_change_persisted():
    verdict, changed = classify_write(
        _endpoint(), _result(200, ORDER_BASELINE),
        _result(200, ORDER_SHIPPED, user_label="B"),
        _result(200, ORDER_SHIPPED))
    assert verdict.verdict == "CONFIRMED"
    assert verdict.severity == "High"
    assert changed == ["status"]
    assert "status" in verdict.reason
    # The reason names the field only — never the value.
    assert "shipped" not in verdict.reason
    assert "processing" not in verdict.reason


def test_classify_write_safe_when_write_refused():
    for status in (401, 403, 404):
        verdict, changed = classify_write(
            _endpoint(), _result(200, ORDER_BASELINE),
            _result(status, '{"error": "forbidden"}', user_label="B"),
            _result(200, ORDER_BASELINE))
        assert verdict.verdict == "SAFE"
        assert changed == []


def test_classify_write_review_when_write_accepted_but_not_persisted():
    verdict, changed = classify_write(
        _endpoint(), _result(200, ORDER_BASELINE),
        _result(200, ORDER_BASELINE, user_label="B"),
        _result(200, ORDER_BASELINE))
    assert verdict.verdict == "REVIEW"
    assert changed == []


def test_classify_write_review_when_baseline_missing():
    verdict, _ = classify_write(
        _endpoint(), _result(404, '{"error": "not found"}'),
        _result(200, ORDER_SHIPPED, user_label="B"),
        _result(200, ORDER_SHIPPED))
    assert verdict.verdict == "REVIEW"


def test_classify_write_review_when_verify_fails():
    verdict, _ = classify_write(
        _endpoint(), _result(200, ORDER_BASELINE),
        _result(200, ORDER_SHIPPED, user_label="B"),
        _result(None, "", error="connection refused"))
    assert verdict.verdict == "REVIEW"


def test_classify_write_review_when_write_errors():
    verdict, _ = classify_write(
        _endpoint(), _result(200, ORDER_BASELINE),
        _result(None, "", error="connection refused", user_label="B"),
        _result(200, ORDER_BASELINE))
    assert verdict.verdict == "REVIEW"


def test_classify_write_review_when_write_server_error():
    verdict, _ = classify_write(
        _endpoint(), _result(200, ORDER_BASELINE),
        _result(500, '{"error": "server error"}', user_label="B"),
        _result(200, ORDER_BASELINE))
    assert verdict.verdict == "REVIEW"


# ------------------------------------------------------- replay: verify endpoint

def test_verify_endpoint_is_get_on_same_path():
    verify = verify_endpoint_for(_endpoint())
    assert verify.method == "GET"
    assert verify.path == "/orders/101"
    assert verify.body is None
    assert verify.source == "verify:PUT /orders/101"


# ------------------------------------------------------- replay: fake session

class _FakeResponse:
    def __init__(self, status, body):
        self.status_code = status
        self.text = body
        self.headers = {}


class _FakeStoreSession:
    """In-memory fake API: reads return the stored order, PUT updates it.

    fixed=True mimics the demo app's fixed mode: User B's write is
    refused with 403 and the store never changes.
    """

    def __init__(self, fixed=False, persist=True):
        self.fixed = fixed
        self.persist = persist
        self.order = {"id": 101, "user_id": 1, "item": "Laptop stand",
                      "amount": 49.99, "status": "processing"}

    def request(self, method, url, headers=None, data=None, timeout=None):
        path = urlparse(url).path
        token = (headers or {}).get("Authorization", "")
        is_b = FAKE_TOKEN_B in token
        if path != "/orders/101":
            return _FakeResponse(404, '{"error": "not found"}')
        if method == "GET":
            return _FakeResponse(200, json.dumps(self.order))
        if method == "PUT":
            if self.fixed and is_b:
                return _FakeResponse(403, '{"error": "forbidden"}')
            if self.persist and data:
                self.order.update(json.loads(data))
            return _FakeResponse(200, json.dumps(self.order))
        return _FakeResponse(405, '{"error": "method not allowed"}')


def test_replay_write_confirms_vulnerable_store():
    session = _FakeStoreSession(fixed=False)
    baseline, write_b, verify = replay_write(
        session, _endpoint(), "http://127.0.0.1:5000",
        FAKE_TOKEN_A, FAKE_TOKEN_B, timeout=5, delay=0)
    verdict, changed = classify_write(_endpoint(), baseline, write_b, verify)
    assert write_b.status == 200
    assert verify.status == 200
    assert verdict.verdict == "CONFIRMED"
    assert changed == ["status"]


def test_replay_write_safe_on_fixed_store():
    session = _FakeStoreSession(fixed=True)
    baseline, write_b, verify = replay_write(
        session, _endpoint(), "http://127.0.0.1:5000",
        FAKE_TOKEN_A, FAKE_TOKEN_B, timeout=5, delay=0)
    verdict, changed = classify_write(_endpoint(), baseline, write_b, verify)
    assert write_b.status == 403
    assert verdict.verdict == "SAFE"
    assert session.order["status"] == "processing"


def test_replay_write_review_when_write_does_not_persist():
    session = _FakeStoreSession(fixed=False, persist=False)
    baseline, write_b, verify = replay_write(
        session, _endpoint(), "http://127.0.0.1:5000",
        FAKE_TOKEN_A, FAKE_TOKEN_B, timeout=5, delay=0)
    verdict, _ = classify_write(_endpoint(), baseline, write_b, verify)
    assert write_b.status == 200
    assert verdict.verdict == "REVIEW"


# ------------------------------------------------------- CLI safety guards

def test_cli_refuses_remote_target_with_allow_write(capsys):
    code = main([
        "--spec", "examples/demo-openapi.yaml",
        "--base-url", "https://example.com",
        "--user-a-token", "a", "--user-b-token", "b",
        "--allow-write",
        "--out", "/tmp/broken0bject-should-not-exist.md",
    ])
    assert code == 2
    assert "lab-only" in capsys.readouterr().err


# ------------------------------------------------------- live demo API tests

def _load_demo_app():
    spec = importlib.util.spec_from_file_location(
        "broken0bject_demo_app", ROOT / "labs" / "demo-api" / "app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def live_demo_api():
    """Run the real Flask demo API on 127.0.0.1 on a free port."""
    from werkzeug.serving import make_server

    demo = _load_demo_app()
    orders_snapshot = copy.deepcopy(demo.ORDERS)
    users_snapshot = copy.deepcopy(demo.USERS)
    fixed_snapshot = demo.FIXED
    server = make_server("127.0.0.1", 0, demo.app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", demo
    finally:
        server.shutdown()
        thread.join(timeout=5)
        demo.ORDERS.clear()
        demo.ORDERS.update(orders_snapshot)
        demo.USERS.clear()
        demo.USERS.update(users_snapshot)
        demo.FIXED = fixed_snapshot


def _run_cli(base_url, out_path, extra_args=()):
    return main([
        "--spec", str(ROOT / "examples" / "demo-openapi.yaml"),
        "--base-url", base_url,
        "--user-a-token", ALICE_TOKEN,
        "--user-b-token", BOB_TOKEN,
        "--delay", "0",
        "--out", str(out_path),
        *extra_args,
    ])


def test_live_vulnerable_demo_write_findings(live_demo_api, tmp_path, capsys):
    base_url, _demo = live_demo_api
    out = tmp_path / "report.md"
    code = _run_cli(base_url, out, extra_args=("--allow-write",))
    assert code == 0
    data = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert len(data["findings"]) == 7
    assert data["summary"] == {"CONFIRMED": 6, "SAFE": 0, "REVIEW": 1}
    writes = {f["endpoint"]: f for f in data["findings"] if f["kind"] == "write"}
    assert set(writes) == {"PUT /orders/101", "PATCH /users/1"}
    order_write = writes["PUT /orders/101"]
    assert order_write["verdict"] == "CONFIRMED"
    assert order_write["changed_fields"] == ["status"]
    assert order_write["verify_status"] == 200
    user_write = writes["PATCH /users/1"]
    assert user_write["verdict"] == "CONFIRMED"
    assert user_write["changed_fields"] == ["role"]
    assert user_write["verify_status"] == 200
    # Redaction still holds for write findings.
    dumped = json.dumps(data)
    assert ALICE_TOKEN not in dumped
    assert BOB_TOKEN not in dumped
    assert "alice@example.local" not in dumped
    assert "Laptop stand" not in dumped
    # No full-body keys — only lengths (note: "user_a_body_length"
    # contains the substring, so check the keys, not the dump).
    assert all("user_a_body" not in f for f in data["findings"])
    assert all("user_b_body" not in f for f in data["findings"])
    assert "<TOKEN_A>" in dumped and "<TOKEN_B>" in dumped


def test_live_fixed_demo_write_findings_safe(live_demo_api, tmp_path):
    base_url, demo = live_demo_api
    demo.FIXED = True
    out = tmp_path / "report.md"
    code = _run_cli(base_url, out, extra_args=("--allow-write",))
    assert code == 0
    data = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert len(data["findings"]) == 7
    assert data["summary"] == {"CONFIRMED": 0, "SAFE": 6, "REVIEW": 1}
    writes = [f for f in data["findings"] if f["kind"] == "write"]
    assert all(f["verdict"] == "SAFE" for f in writes)
    assert all(f["changed_fields"] == [] for f in writes)


def test_live_read_only_mode_skips_writes(live_demo_api, tmp_path, capsys):
    base_url, _demo = live_demo_api
    out = tmp_path / "report.md"
    code = _run_cli(base_url, out)  # no --allow-write
    assert code == 0
    captured = capsys.readouterr().out
    assert "SKIP PUT /orders/101 — write method" in captured
    assert "SKIP PATCH /users/1 — write method" in captured
    data = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert len(data["findings"]) == 5
    assert data["summary"] == {"CONFIRMED": 4, "SAFE": 0, "REVIEW": 1}
    assert all(f["kind"] == "read" for f in data["findings"])


def test_live_delete_never_replayed_even_with_allow_write(
        live_demo_api, tmp_path, capsys):
    base_url, demo = live_demo_api
    spec_path = tmp_path / "delete-spec.yaml"
    spec_path.write_text(
        "openapi: 3.0.3\ninfo:\n  title: t\n  version: '1.0'\npaths:\n"
        "  /orders/{orderId}:\n    get:\n      parameters:\n"
        "        - {name: orderId, in: path, schema: {type: integer}}\n"
        "      responses: {'200': {description: ok}}\n"
        "    delete:\n      parameters:\n"
        "        - {name: orderId, in: path, schema: {type: integer}}\n"
        "      responses: {'200': {description: ok}}\n",
        encoding="utf-8",
    )
    code = main([
        "--spec", str(spec_path),
        "--base-url", base_url,
        "--user-a-token", ALICE_TOKEN,
        "--user-b-token", BOB_TOKEN,
        "--delay", "0",
        "--allow-write",
        "--out", str(tmp_path / "report.md"),
    ])
    assert code == 0
    captured = capsys.readouterr().out
    assert "SKIP DELETE /orders/101 — DELETE is never replayed" in captured
    data = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert len(data["findings"]) == 1
    assert data["findings"][0]["endpoint"] == "GET /orders/101"
    # The order is still there — nothing was deleted.
    assert 101 in demo.ORDERS
