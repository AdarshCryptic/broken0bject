"""Unit tests for the response differ."""
from broken0bject.differ import compare, normalise_body, owner_markers_from_body


def test_identical_bodies_are_equal():
    a = '{"id": 101, "user_id": 1, "amount": 49.99}'
    assert compare(a, a).equal is True


def test_timestamps_and_uuids_are_ignored():
    a = '{"id": 101, "timestamp": "2026-11-27T10:00:00Z", "request_id": "11111111-1111-1111-1111-111111111111"}'
    b = '{"id": 101, "timestamp": "2026-11-27T10:00:05Z", "request_id": "22222222-2222-2222-2222-222222222222"}'
    assert compare(a, b).equal is True


def test_real_data_difference_is_not_ignored():
    a = '{"id": 101, "user_id": 1, "amount": 49.99}'
    b = '{"id": 102, "user_id": 2, "amount": 29.99}'
    result = compare(a, b)
    assert result.equal is False
    assert "user_id" in result.diff_keys


def test_non_json_bodies():
    assert compare("hello world", "hello world").equal is True
    assert compare("hello world", "goodbye world").equal is False


def test_empty_body():
    assert compare("", "").equal is True


def test_owner_markers_extracted():
    markers = owner_markers_from_body('{"id": 101, "user_id": 1, "email": "alice@example.local"}')
    assert "1" in markers
    assert "alice@example.local" in markers


def test_normalise_ignores_created_at():
    assert normalise_body('{"created_at": "2026-01-01T00:00:00Z", "id": 1}') == {
        "created_at": "<ignored>", "id": 1,
    }
