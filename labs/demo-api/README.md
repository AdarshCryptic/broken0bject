# broken0bject demo API

Tiny deliberately vulnerable Flask app, lab-only on `127.0.0.1:5000`.

Seeded users:
- Alice (User A) — token `broken0bject-alice-token`, owns orders 101, 103 and invoice INV-101
- Bob (User B) — token `broken0bject-bob-token`, owns order 102 and invoice INV-102

## Run it

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python app.py            # vulnerable mode
BROKEN0BJECT_FIXED=1 .venv/bin/python app.py   # fixed mode (ownership checks on)
```

Or from the project root, using the project's venv (already has Flask):

```bash
../../.venv/bin/python app.py
BROKEN0BJECT_FIXED=1 ../../.venv/bin/python app.py
```

## Endpoints

| Endpoint | Vulnerable | Fixed |
|---|---|---|
| `GET /users/{id}` | any user, any id | 403 unless own id |
| `GET /orders/{id}` | any user, any order | 403 unless own order |
| `GET /orders?user_id=` | any user's orders | 403 unless own id |
| `GET /invoices?invoice=` | any invoice | 403 unless own invoice |
| `GET /products/{id}` | public, no auth | public, no auth |
