# broken0bject — BOLA Replay Harness

broken0bject is a Python tool that finds broken access control (BOLA / IDOR) in APIs.
It takes two test accounts, replays User A's requests as User B, and diffs the responses.
If User B can see User A's private data, it flags it and writes a HackerOne-ready proof.
It is read-only by default and lab-only — localhost targets only in Phase 1.

## Install

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
# Lab demo API only:
.venv/bin/pip install -r labs/demo-api/requirements.txt
```

Requires Python 3.9+.

## Quick start — demo lab

```bash
# 1. Start the vulnerable demo API (new terminal)
.venv/bin/python labs/demo-api/app.py
#    http://127.0.0.1:5000 — Alice owns orders 101/103, Bob owns 102

# 2. Run broken0bject against it
.venv/bin/python -m broken0bject \
  --spec examples/demo-openapi.yaml \
  --base-url http://127.0.0.1:5000 \
  --user-a-token broken0bject-alice-token \
  --user-b-token broken0bject-bob-token \
  --out examples/sample-report.md

# 3. Check the fixed version — should find 0 CONFIRMED
BROKEN0BJECT_FIXED=1 .venv/bin/python labs/demo-api/app.py
.venv/bin/python -m broken0bject \
  --spec examples/demo-openapi.yaml \
  --base-url http://127.0.0.1:5000 \
  --user-a-token broken0bject-alice-token \
  --user-b-token broken0bject-bob-token \
  --out /tmp/broken0bject-fixed-report.md
```

Other spec formats work the same way:

```bash
.venv/bin/python -m broken0bject --spec examples/demo-burp.xml --base-url http://127.0.0.1:5000 --user-a-token broken0bject-alice-token --user-b-token broken0bject-bob-token --out /tmp/burp-report.md
.venv/bin/python -m broken0bject --spec examples/demo.har --base-url http://127.0.0.1:5000 --user-a-token broken0bject-alice-token --user-b-token broken0bject-bob-token --out /tmp/har-report.md
```

## How it decides

| User B result | Verdict |
|---|---|
| 403 / 404 / 401 | SAFE — access control held |
| 200, same object data as User A (object-ID endpoint) | **CONFIRMED BOLA — High** |
| 200, body still contains User A's owner data | **CONFIRMED BOLA — High** |
| 200, identical data on a public endpoint | REVIEW — verify it really is public |
| Anything else (errors, 500s, unclear baseline) | REVIEW — human must check |

The differ ignores timestamps, UUIDs and request IDs, so two responses
for the same object compare equal even when the server stamps them
differently. Real data differences are never ignored.

## Safety rules — non-negotiable

- **Lab-only, localhost only.** Phase 1 refuses any `--base-url` that is
  not `localhost` / `127.0.0.1`.
- **Read-only by default.** Only GET / HEAD / OPTIONS are replayed.
  Use `--allow-write` only in a lab, for POST / PUT / PATCH.
- **DELETE is never replayed**, even with `--allow-write`.
- Never point broken0bject at a real site, never validate live credentials,
  never claim a real subdomain, never send real emails.
- Only run against systems you own or have written permission to test.
- **Reports are redacted by design.** Curl commands show `<TOKEN_A>` /
  `<TOKEN_B>` instead of real tokens, and response bodies are never
  written to a report — only body lengths and whether they matched.
  See `SECURITY.md` for the full rule: no real secrets, tokens, or
  private data in code or reports, ever.

## Before every GitHub upload

Run these every time, before pushing anything:

```bash
.venv/bin/python -m pytest tests/ -v
.venv/bin/python scripts/pre_upload_check.py
```

Then:

1. Read the diff (`git diff`, `git status`) — every changed file, line by line.
2. Check the report files (`examples/sample-report.md` / `.json`) —
   confirm no real token and no response body text is in them.
3. Only push when the tests pass **and** the pre-upload check passes
   (exit 0). If the check fails, fix every finding it lists first.
   Never upload around it.

## Example output

```
broken0bject: 5 endpoint(s) from examples/demo-openapi.yaml
broken0bject: target http://127.0.0.1:5000 (lab-only, localhost)
broken0bject: read-only mode — GET/HEAD/OPTIONS only, DELETE never replayed
  TEST GET /users/1 ... CONFIRMED (A=200 B=200)
  TEST GET /orders/101 ... CONFIRMED (A=200 B=200)
  TEST GET /orders ... CONFIRMED (A=200 B=200)
  TEST GET /invoices ... CONFIRMED (A=200 B=200)
  TEST GET /products/1 ... REVIEW (A=200 B=200)

broken0bject: 5 tested, 0 skipped — CONFIRMED=4 SAFE=0 REVIEW=1
broken0bject: report written to examples/sample-report.md
broken0bject: JSON written to examples/sample-report.json
```

Each finding in the report has a curl replay for A and B, severity,
and a HackerOne-ready PoC template (title, steps to reproduce,
expected behaviour, impact, fix).

## Project layout

```
broken0bject/            # CLI, parsers, replay engine, differ, classifier, reporter
tests/              # unit tests for parser, differ, classifier, CLI safety
labs/demo-api/      # vulnerable + fixed Flask demo API (localhost only)
labs/docker-compose.yml  # Juice Shop + crAPI (needs Docker, local use)
examples/           # demo OpenAPI / Burp XML / HAR specs + sample report
```

## Tests

```bash
.venv/bin/python -m pytest tests/ -v
```

## Status

Phase 1 — done. Working CLI, three parsers, two-user replay, differ,
classifier, Markdown + JSON reporter, demo lab with vulnerable and
fixed modes, unit tests.

Remaining (Phase 2): BOPLA write-field testing, OpenAPI body replay,
Juice Shop / crAPI verified runs, `--allow-write` lab tests.
