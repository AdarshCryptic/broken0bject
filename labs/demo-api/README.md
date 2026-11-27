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
| `PUT /orders/{id}` (Phase 2) | any user can change any order's status / amount / item | 403 unless own order |
| `PATCH /users/{id}` (Phase 2) | any user can change any user, including setting another user's role to `admin` | 403 unless own id |

The write endpoints are only replayed by broken0bject with
`--allow-write`, in a lab. Only the fields `status`, `amount`,
`item` (orders) and `name`, `role` (users) may be changed —
owner / privilege fields such as `user_id` are never accepted
from a request body.

The data lives in memory: restart the app for a clean state
between runs. After a vulnerable write run, order 101's status
is `shipped` and Alice's role is `admin` until you restart —
a second write run would see those as its baseline and could
not prove the write again.
