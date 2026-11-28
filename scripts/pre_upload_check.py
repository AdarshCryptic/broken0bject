#!/usr/bin/env python3
"""Pre-upload check for broken0bject.

Scans the repo for high-risk secrets before anything is pushed to
GitHub. Stdlib only. Run it before every upload:

    python scripts/pre_upload_check.py

Exit code 0 means clean. Exit code 1 means findings were found;
each one is printed as file:line with a short description. Fix
every finding before uploading — never upload around the check.

What it looks for:
- AWS access-key IDs, GitHub token prefixes, private-key headers.
- Assignments of a password / API key / secret / access token to a
  quoted value.
- A Bearer header value that is not an allowlisted fake demo token.
- A real email address (anything not on the example.local or
  test.local domains — both are non-routable fake domains, so an
  address on either can never be a real person's email).

Allowlist (the only exceptions, ever):
- The two fake demo tokens used by labs/demo-api on localhost.
- Email addresses on the example.local or test.local domains
  (fake by definition; test.local is used by the Juice Shop lab
  accounts, e.g. alice@test.local — a local-only test account).

The script scans itself too, so keep this file clean: never put a
real credential in it, in a comment, or in an example string.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

EXCLUDE_DIRS = {
    ".venv",
    "__pycache__",
    ".git",
    ".pytest_cache",
    ".tox",
    "node_modules",
}

# The only token values that may appear in this repo. They are fake,
# localhost-only demo values for labs/demo-api, and are never valid
# against any real system.
ALLOWLISTED_TOKENS = frozenset(
    {"broken0bject-alice-token", "broken0bject-bob-token"}
)

PLACEHOLDER_VALUES = frozenset(
    {"changeme", "example", "your-token-here", "replace-me", "test"}
)

AWS_KEY = re.compile(r"AKIA[0-9A-Z]{16}")
GITHUB_TOKEN = re.compile(r"(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9]{20,}")
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")
SENSITIVE_ASSIGNMENT = re.compile(
    r"""(?i)\b(password|passwd|api[_-]?key|secret|client_secret|access_token)\b"""
    r"""\s*[:=]\s*["']([^"']{3,})["']"""
)
BEARER_VALUE = re.compile(r"Bearer\s+([A-Za-z0-9._\-~+/=]{8,})")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _is_placeholder(value: str) -> bool:
    return (
        value in PLACEHOLDER_VALUES
        or value.startswith("<")
        or value in ALLOWLISTED_TOKENS
    )


def check_line(line: str) -> list[str]:
    """Return a list of finding descriptions for one line of text."""
    findings: list[str] = []
    if AWS_KEY.search(line):
        findings.append("AWS access-key ID")
    if GITHUB_TOKEN.search(line):
        findings.append("GitHub token")
    if PRIVATE_KEY.search(line):
        findings.append("private key header")
    for match in SENSITIVE_ASSIGNMENT.finditer(line):
        value = match.group(2)
        if not _is_placeholder(value):
            findings.append(f"hardcoded {match.group(1).lower()} value")
    for match in BEARER_VALUE.finditer(line):
        value = match.group(1)
        if not _is_placeholder(value):
            findings.append("Bearer token value (not an allowlisted demo token)")
    for match in EMAIL.finditer(line):
        address = match.group(0)
        if not (
            address.endswith("@example.local")
            or address.endswith("@test.local")
        ):
            findings.append(f"email address {address}")
    return findings


def iter_text_files(root: Path):
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in path.relative_to(root).parts):
            continue
        if path.suffix in {".pyc", ".pyo"}:
            continue
        yield path


def run(root: Path) -> int:
    total = 0
    for path in iter_text_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary / unreadable files are not scanned
        rel = path.relative_to(root)
        for lineno, line in enumerate(text.splitlines(), 1):
            for finding in check_line(line):
                print(f"{rel}:{lineno}: {finding}")
                total += 1
    if total:
        print(f"pre-upload check FAILED: {total} finding(s) — fix before uploading")
        return 1
    print("pre-upload check passed: no secrets found")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pre_upload_check",
        description="Scan the broken0bject repo for secrets before uploading.",
    )
    parser.add_argument("--root", default=str(ROOT), help="Repo root to scan")
    args = parser.parse_args(argv)
    return run(Path(args.root))


if __name__ == "__main__":
    raise SystemExit(main())
