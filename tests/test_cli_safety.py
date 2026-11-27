"""Safety tests: broken0bject must refuse non-localhost targets in Phase 1."""
from broken0bject.cli import main
from broken0bject.replay import is_localhost


def test_localhost_allowed():
    assert is_localhost("http://127.0.0.1:5000") is True
    assert is_localhost("http://localhost:3000") is True


def test_remote_host_rejected():
    assert is_localhost("https://example.com") is False
    assert is_localhost("http://192.168.1.10:5000") is False


def test_cli_refuses_remote_target(capsys):
    code = main([
        "--spec", "examples/demo-openapi.yaml",
        "--base-url", "https://example.com",
        "--user-a-token", "a", "--user-b-token", "b",
        "--out", "/tmp/broken0bject-should-not-exist.md",
    ])
    assert code == 2
    assert "lab-only" in capsys.readouterr().err
