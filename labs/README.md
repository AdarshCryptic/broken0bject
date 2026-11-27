# broken0bject labs

Lab-only targets, all on localhost.

## 1. Demo API (default, no Docker needed)

```bash
.venv/bin/python labs/demo-api/app.py
# vulnerable mode — broken0bject should find 4 CONFIRMED BOLAs
BROKEN0BJECT_FIXED=1 .venv/bin/python labs/demo-api/app.py
# fixed mode — broken0bject should find 0 CONFIRMED
```

## 2. OWASP Juice Shop (needs Docker)

```bash
docker compose -f labs/docker-compose.yml up -d juice-shop
# http://localhost:3000 — try /rest/basket/:id, /api/users
```

## 3. crAPI (needs Docker, upstream compose)

crAPI — Completely Ridiculous API — is built for BOLA/BFLA practice.
Use the upstream compose file from https://github.com/levoai/demo-apps
and point broken0bject at `http://localhost:8888` with two crAPI test accounts.

Never point broken0bject at a real site. Phase 1 refuses non-localhost targets.
