# broken0bject — BOLA Replay Harness

broken0bject is a Python tool that finds broken access control (BOLA / IDOR) in APIs.
It takes two test accounts, replays User A's requests as User B, and diffs the responses.
If User B can see User A's private data, it flags it and writes a HackerOne-ready proof.
Phase 2 adds BOPLA write-field testing: with `--allow-write` it replays
POST / PUT / PATCH requests as User B and verifies with a follow-up read
as User A whether User B changed User A's data.
It is read-only by default and lab-only — localhost targets only.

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

# 2. Run broken0bject against it (read-only)
.venv/bin/python -m broken0bject \
  --spec examples/demo-openapi.yaml \
  --base-url http://127.0.0.1:5000 \
  --user-a-token broken0bject-alice-token \
  --user-b-token broken0bject-bob-token \
  --out examples/sample-report.md

# 2b. Run the Phase 2 write tests as well (BOPLA) — lab only.
# Restart the demo API first for a clean state: writes mutate the
# lab data, and a write that already happened cannot be proven again.
.venv/bin/python -m broken0bject \
  --spec examples/demo-openapi.yaml \
  --base-url http://127.0.0.1:5000 \
  --user-a-token broken0bject-alice-token \
  --user-b-token broken0bject-bob-token \
  --allow-write \
  --out examples/sample-report.md
#    7 tested — CONFIRMED=6 (4 BOLA reads + 2 BOPLA writes), REVIEW=1

# 3. Check the fixed version — should find 0 CONFIRMED
BROKEN0BJECT_FIXED=1 .venv/bin/python labs/demo-api/app.py
.venv/bin/python -m broken0bject \
  --spec examples/demo-openapi.yaml \
  --base-url http://127.0.0.1:5000 \
  --user-a-token broken0bject-alice-token \
  --user-b-token broken0bject-bob-token \
  --allow-write \
  --out /tmp/broken0bject-fixed-report.md
#    7 tested — CONFIRMED=0, SAFE=6, REVIEW=1
```

Other spec formats work the same way:

```bash
.venv/bin/python -m broken0bject --spec examples/demo-burp.xml --base-url http://127.0.0.1:5000 --user-a-token broken0bject-alice-token --user-b-token broken0bject-bob-token --out /tmp/burp-report.md
.venv/bin/python -m broken0bject --spec examples/demo.har --base-url http://127.0.0.1:5000 --user-a-token broken0bject-alice-token --user-b-token broken0bject-bob-token --out /tmp/har-report.md
```

## How it decides

### Reads (BOLA / IDOR)

| User B result | Verdict |
|---|---|
| 403 / 404 / 401 | SAFE — access control held |
| 200, same object data as User A (object-ID endpoint) | **CONFIRMED BOLA — High** |
| 200, body still contains User A's owner data | **CONFIRMED BOLA — High** |
| 200, identical data on a public endpoint | REVIEW — verify it really is public |
| Anything else (errors, 500s, unclear baseline) | REVIEW — human must check |

### Writes (BOPLA — Phase 2, only with `--allow-write`)

Each write is a three-step test: baseline read as User A, write as
User B, follow-up read as User A. A write's own 2xx is never proof
on its own — only the follow-up read proves the change persisted.

| User B write + follow-up read | Verdict |
|---|---|
| Write refused 403 / 404 / 401 | SAFE — access control held |
| Write 2xx **and** the follow-up read shows a field from the write body, changed from its baseline value | **CONFIRMED BOPLA — High** |
| Write 2xx but the follow-up read shows no change | REVIEW — write accepted but did not persist, or no readable object to verify against |
| Write errored, no baseline, verify failed | REVIEW — human must check |

The differ ignores timestamps, UUIDs and request IDs, so two responses
for the same object compare equal even when the server stamps them
differently. Real data differences are never ignored. A write only
counts as CONFIRMED when the changed field's value matches what the
write sent and differs from the baseline — a value that was already
there before the write is never counted.

## Safety rules — non-negotiable

- **Lab-only, localhost only.** broken0bject refuses any `--base-url` that is
  not `localhost` / `127.0.0.1`.
- **Read-only by default.** Only GET / HEAD / OPTIONS are replayed.
  Use `--allow-write` only in a lab, for POST / PUT / PATCH.
  Writes mutate lab data: restart the demo API between runs for a
  clean state, and never use `--allow-write` outside a lab you own.
  The tool reads first and writes last, so a write can never pollute
  a read finding in the same run — but a second run against the same
  still-mutated lab will see the first run's changes as its baseline.
- **DELETE is never replayed**, even with `--allow-write`.
- **A write's 2xx is not proof.** A BOPLA finding needs the follow-up
  read as User A to show the change persisted. Without that, the
  verdict is REVIEW.
- Never point broken0bject at a real site, never validate live credentials,
  never claim a real subdomain, never send real emails.
- Only run against systems you own or have written permission to test.
- **Reports are redacted by design.** Curl commands show `<TOKEN_A>` /
  `<TOKEN_B>` instead of real tokens, and response bodies are never
  written to a report — only body lengths and whether they matched.
  Write findings record only the *names* of the fields User B changed,
  never their values. See `SECURITY.md` for the full rule: no real
  secrets, tokens, or private data in code or reports, ever.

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

With `--allow-write` against the vulnerable demo API:

```
broken0bject: 7 endpoint(s) from examples/demo-openapi.yaml
broken0bject: target http://127.0.0.1:5000 (lab-only, localhost)
broken0bject: write mode — POST/PUT/PATCH replayed in the lab, each write verified by a follow-up read as User A, DELETE never replayed
  TEST GET /users/1 ... CONFIRMED (A=200 B=200)
  TEST GET /orders/101 ... CONFIRMED (A=200 B=200)
  TEST GET /orders ... CONFIRMED (A=200 B=200)
  TEST GET /invoices ... CONFIRMED (A=200 B=200)
  TEST GET /products/1 ... REVIEW (A=200 B=200)
  TEST PATCH /users/1 (write) ... CONFIRMED (B-write=200 verify=200 changed=role)
  TEST PUT /orders/101 (write) ... CONFIRMED (B-write=200 verify=200 changed=status)

broken0bject: 7 tested, 0 skipped — CONFIRMED=6 SAFE=0 REVIEW=1
broken0bject: report written to examples/sample-report.md
broken0bject: JSON written to examples/sample-report.json
```

Without `--allow-write` the two writes are skipped and the run is the
Phase 1 read-only result: 5 tested, 2 skipped, CONFIRMED=4, REVIEW=1.

Each finding in the report has a curl replay for A and B, severity,
and a HackerOne-ready PoC template (title, steps to reproduce,
expected behaviour, impact, fix). Write findings get a BOPLA PoC
instead: baseline read, write as B, verify read as A, and the names
of the fields that changed.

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

Phase 2 — done (v0.2.0). BOPLA write-field testing with `--allow-write`:
three-step write test (baseline read, write as B, verify read as A),
BOPLA classifier, write findings and BOPLA PoCs in the reports,
OpenAPI request-body replay (explicit example, or a body built from
the schema when there is no example), demo lab write endpoints
(`PUT /orders/{id}`, `PATCH /users/{id}`) in vulnerable and fixed
modes, 54 unit tests including live end-to-end runs against the
real demo API.

Remaining: verified runs against Juice Shop and crAPI (needs Docker
on Adarsh's machine — Docker is not available in this sandbox, so
those two were not run here, only the compose definitions exist).
