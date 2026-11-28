# broken0bject labs

Lab-only targets, all on localhost.

## 1. Demo API (default, no Docker needed)

```bash
.venv/bin/python labs/demo-api/app.py
# vulnerable mode — broken0bject should find 4 CONFIRMED BOLAs
# (6 CONFIRMED with --allow-write: 4 BOLA reads + 2 BOPLA writes)
BROKEN0BJECT_FIXED=1 .venv/bin/python labs/demo-api/app.py
# fixed mode — broken0bject should find 0 CONFIRMED
```

Restart the demo API between runs: writes mutate its in-memory
data, and a second write run would see the first run's changes
as its baseline.

## 2. OWASP Juice Shop (needs Docker)

```bash
docker compose -f labs/docker-compose.yml up -d juice-shop
# http://localhost:3000
```

Register two test accounts in Juice Shop (lab-only test details),
then get each one's login token — the tokens stay on your machine,
never in the repo:

```bash
# User A (Alice) — copy the "token" value from the JSON output
curl -s -X POST http://127.0.0.1:3000/rest/user/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@test.local","password":"<YOUR_TEST_PASSWORD>"}'

# User B (Bob) — same, with Bob's email
curl -s -X POST http://127.0.0.1:3000/rest/user/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"bob@test.local","password":"<YOUR_TEST_PASSWORD>"}'
```

Replace `<YOUR_TEST_PASSWORD>` with the password you registered
the accounts with. The password is never written into the repo.

Run broken0bject against Juice Shop with the spec in
`examples/juice-shop-openapi.yaml` (basket IDOR + user-profile IDOR
+ user-listing BFLA). Substitute your own tokens for the
placeholders — never paste real tokens into a file or a report:

```bash
.venv/bin/python -m broken0bject \
  --spec examples/juice-shop-openapi.yaml \
  --base-url http://127.0.0.1:3000 \
  --user-a-token <TOKEN_A> \
  --user-b-token <TOKEN_B> \
  --out examples/juice-shop-report.md
```

Expected: Juice Shop is intentionally vulnerable, so
`GET /rest/basket/1` and `GET /api/Users/1` should come back
CONFIRMED (both users get HTTP 200 with the same object data).
`GET /api/Users` has no object ID, so it shows as REVIEW — a human
checks that both users really got the full user list.

The spec tests id "1" (a seeded object). To test Alice's own
basket/user instead, find her ids from her login token payload
or `GET /rest/user/whoami` as Alice — see the comments at the top
of `examples/juice-shop-openapi.yaml`.

## 3. crAPI (needs Docker, upstream compose)

crAPI — Completely Ridiculous API — is built for BOLA/BFLA practice.
Use the upstream compose file from https://github.com/levoai/demo-apps
and point broken0bject at `http://localhost:8888` with two crAPI test accounts.

Never point broken0bject at a real site. broken0bject refuses non-localhost targets.
