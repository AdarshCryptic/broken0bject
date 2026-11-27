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
# http://localhost:3000 — try /rest/basket/:id, /api/users
```

## 3. crAPI (needs Docker, upstream compose)

crAPI — Completely Ridiculous API — is built for BOLA/BFLA practice.
Use the upstream compose file from https://github.com/levoai/demo-apps
and point broken0bject at `http://localhost:8888` with two crAPI test accounts.

Never point broken0bject at a real site. broken0bject refuses non-localhost targets.
