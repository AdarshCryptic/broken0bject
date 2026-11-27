# broken0bject Report — BOLA / IDOR Replay

- **Target (lab only):** `http://127.0.0.1:5000`
- **Spec:** `examples/demo-openapi.yaml`
- **Generated:** 2026-11-27 14:29 UTC
- **Endpoints tested:** 7
- **CONFIRMED BOLA:** 6 | **SAFE:** 0 | **REVIEW:** 1

- **Redaction:** curl commands in this report show `<TOKEN_A>` / `<TOKEN_B>` instead of real tokens — substitute your own token before replaying. Response bodies are never included in this report, only their lengths and whether they matched.

## Summary

| Endpoint | Type | Verdict | Severity | A | B |
|---|---|---|---|---|---|
| `GET /users/1` | read | **CONFIRMED** | High | 200 | 200 |
| `GET /orders/101` | read | **CONFIRMED** | High | 200 | 200 |
| `GET /orders` | read | **CONFIRMED** | High | 200 | 200 |
| `GET /invoices` | read | **CONFIRMED** | High | 200 | 200 |
| `GET /products/1` | read | **REVIEW** | Medium | 200 | 200 |
| `PATCH /users/1` | write | **CONFIRMED** | High | 200 | 200 |
| `PUT /orders/101` | write | **CONFIRMED** | High | 200 | 200 |

## Findings

### 1. `GET /users/1` — CONFIRMED

- **Severity:** High
- **Source:** `openapi:/users/{userId} GET`
- **Test type:** read (BOLA)
- **Object-ID endpoint:** yes
- **User A:** HTTP 200 (5 ms)
- **User B:** HTTP 200 (4 ms)
- **Reason:** User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR.

**Replay as User A:**

```bash
curl -s -X GET http://127.0.0.1:5000/users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'
```

**Replay as User B:**

```bash
curl -s -X GET http://127.0.0.1:5000/users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'
```

### HackerOne-ready PoC

**Title:** Broken Access Control (BOLA/IDOR) on `GET /users/1` — User B can access User A's data

**Severity:** High

**Description:**
User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR. The endpoint does not check that the authenticated user owns
the requested object before returning it.

**Steps to reproduce:**
1. Log in as User A and request the object:
   `curl -s -X GET http://127.0.0.1:5000/users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
2. Log in as User B (a different, low-privilege user) and replay the
   exact same request, only swapping the token:
   `curl -s -X GET http://127.0.0.1:5000/users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'`
3. Observe that User B receives HTTP 200 with User A's data,
   instead of HTTP 403 / 404.

**Note:** the curl commands above show `<TOKEN_A>` / `<TOKEN_B>`
instead of real tokens. Substitute your own token before replaying.

**Expected behaviour:** User B should receive HTTP 403 (Forbidden)
or 404 (Not Found) — the server must verify ownership before
returning the object.

**Impact:** An attacker with any low-privilege account can read
another user's private data by changing only the object ID.
With other object types the same flaw can expose invoices, profiles,
or documents belonging to other tenants.

**Fix:** Enforce an ownership / authorisation check on every
object-ID endpoint (server-side, before returning data), and add a
regression test that replays User A's request as User B and asserts
403 / 404.

### 2. `GET /orders/101` — CONFIRMED

- **Severity:** High
- **Source:** `openapi:/orders/{orderId} GET`
- **Test type:** read (BOLA)
- **Object-ID endpoint:** yes
- **User A:** HTTP 200 (2 ms)
- **User B:** HTTP 200 (4 ms)
- **Reason:** User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR.

**Replay as User A:**

```bash
curl -s -X GET http://127.0.0.1:5000/orders/101 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'
```

**Replay as User B:**

```bash
curl -s -X GET http://127.0.0.1:5000/orders/101 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'
```

### HackerOne-ready PoC

**Title:** Broken Access Control (BOLA/IDOR) on `GET /orders/101` — User B can access User A's data

**Severity:** High

**Description:**
User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR. The endpoint does not check that the authenticated user owns
the requested object before returning it.

**Steps to reproduce:**
1. Log in as User A and request the object:
   `curl -s -X GET http://127.0.0.1:5000/orders/101 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
2. Log in as User B (a different, low-privilege user) and replay the
   exact same request, only swapping the token:
   `curl -s -X GET http://127.0.0.1:5000/orders/101 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'`
3. Observe that User B receives HTTP 200 with User A's data,
   instead of HTTP 403 / 404.

**Note:** the curl commands above show `<TOKEN_A>` / `<TOKEN_B>`
instead of real tokens. Substitute your own token before replaying.

**Expected behaviour:** User B should receive HTTP 403 (Forbidden)
or 404 (Not Found) — the server must verify ownership before
returning the object.

**Impact:** An attacker with any low-privilege account can read
another user's private data by changing only the object ID.
With other object types the same flaw can expose invoices, profiles,
or documents belonging to other tenants.

**Fix:** Enforce an ownership / authorisation check on every
object-ID endpoint (server-side, before returning data), and add a
regression test that replays User A's request as User B and asserts
403 / 404.

### 3. `GET /orders` — CONFIRMED

- **Severity:** High
- **Source:** `openapi:/orders GET`
- **Test type:** read (BOLA)
- **Object-ID endpoint:** yes
- **User A:** HTTP 200 (3 ms)
- **User B:** HTTP 200 (3 ms)
- **Reason:** User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR.

**Replay as User A:**

```bash
curl -s -X GET 'http://127.0.0.1:5000/orders?user_id=1' -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'
```

**Replay as User B:**

```bash
curl -s -X GET 'http://127.0.0.1:5000/orders?user_id=1' -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'
```

### HackerOne-ready PoC

**Title:** Broken Access Control (BOLA/IDOR) on `GET /orders` — User B can access User A's data

**Severity:** High

**Description:**
User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR. The endpoint does not check that the authenticated user owns
the requested object before returning it.

**Steps to reproduce:**
1. Log in as User A and request the object:
   `curl -s -X GET 'http://127.0.0.1:5000/orders?user_id=1' -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
2. Log in as User B (a different, low-privilege user) and replay the
   exact same request, only swapping the token:
   `curl -s -X GET 'http://127.0.0.1:5000/orders?user_id=1' -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'`
3. Observe that User B receives HTTP 200 with User A's data,
   instead of HTTP 403 / 404.

**Note:** the curl commands above show `<TOKEN_A>` / `<TOKEN_B>`
instead of real tokens. Substitute your own token before replaying.

**Expected behaviour:** User B should receive HTTP 403 (Forbidden)
or 404 (Not Found) — the server must verify ownership before
returning the object.

**Impact:** An attacker with any low-privilege account can read
another user's private data by changing only the object ID.
With other object types the same flaw can expose invoices, profiles,
or documents belonging to other tenants.

**Fix:** Enforce an ownership / authorisation check on every
object-ID endpoint (server-side, before returning data), and add a
regression test that replays User A's request as User B and asserts
403 / 404.

### 4. `GET /invoices` — CONFIRMED

- **Severity:** High
- **Source:** `openapi:/invoices GET`
- **Test type:** read (BOLA)
- **Object-ID endpoint:** yes
- **User A:** HTTP 200 (2 ms)
- **User B:** HTTP 200 (3 ms)
- **Reason:** User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR.

**Replay as User A:**

```bash
curl -s -X GET 'http://127.0.0.1:5000/invoices?invoice=INV-101' -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'
```

**Replay as User B:**

```bash
curl -s -X GET 'http://127.0.0.1:5000/invoices?invoice=INV-101' -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'
```

### HackerOne-ready PoC

**Title:** Broken Access Control (BOLA/IDOR) on `GET /invoices` — User B can access User A's data

**Severity:** High

**Description:**
User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR. The endpoint does not check that the authenticated user owns
the requested object before returning it.

**Steps to reproduce:**
1. Log in as User A and request the object:
   `curl -s -X GET 'http://127.0.0.1:5000/invoices?invoice=INV-101' -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
2. Log in as User B (a different, low-privilege user) and replay the
   exact same request, only swapping the token:
   `curl -s -X GET 'http://127.0.0.1:5000/invoices?invoice=INV-101' -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'`
3. Observe that User B receives HTTP 200 with User A's data,
   instead of HTTP 403 / 404.

**Note:** the curl commands above show `<TOKEN_A>` / `<TOKEN_B>`
instead of real tokens. Substitute your own token before replaying.

**Expected behaviour:** User B should receive HTTP 403 (Forbidden)
or 404 (Not Found) — the server must verify ownership before
returning the object.

**Impact:** An attacker with any low-privilege account can read
another user's private data by changing only the object ID.
With other object types the same flaw can expose invoices, profiles,
or documents belonging to other tenants.

**Fix:** Enforce an ownership / authorisation check on every
object-ID endpoint (server-side, before returning data), and add a
regression test that replays User A's request as User B and asserts
403 / 404.

### 5. `GET /products/1` — REVIEW

- **Severity:** Medium
- **Source:** `openapi:/products/{productId} GET`
- **Test type:** read (BOLA)
- **Object-ID endpoint:** yes
- **User A:** HTTP 200 (2 ms)
- **User B:** HTTP 200 (3 ms)
- **Reason:** Endpoint is marked public; identical data for A and B is expected. Verify the data really is public before closing this.

**Replay as User A:**

```bash
curl -s -X GET http://127.0.0.1:5000/products/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'
```

**Replay as User B:**

```bash
curl -s -X GET http://127.0.0.1:5000/products/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'
```

### HackerOne-ready PoC

**Title:** Broken Access Control (BOLA/IDOR) on `GET /products/1` — User B can access User A's data

**Severity:** Medium

**Description:**
Endpoint is marked public; identical data for A and B is expected. Verify the data really is public before closing this. The endpoint does not check that the authenticated user owns
the requested object before returning it.

**Steps to reproduce:**
1. Log in as User A and request the object:
   `curl -s -X GET http://127.0.0.1:5000/products/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
2. Log in as User B (a different, low-privilege user) and replay the
   exact same request, only swapping the token:
   `curl -s -X GET http://127.0.0.1:5000/products/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'`
3. Observe that User B receives HTTP 200 with User A's data,
   instead of HTTP 403 / 404.

**Note:** the curl commands above show `<TOKEN_A>` / `<TOKEN_B>`
instead of real tokens. Substitute your own token before replaying.

**Expected behaviour:** User B should receive HTTP 403 (Forbidden)
or 404 (Not Found) — the server must verify ownership before
returning the object.

**Impact:** An attacker with any low-privilege account can read
another user's private data by changing only the object ID.
With other object types the same flaw can expose invoices, profiles,
or documents belonging to other tenants.

**Fix:** Enforce an ownership / authorisation check on every
object-ID endpoint (server-side, before returning data), and add a
regression test that replays User A's request as User B and asserts
403 / 404.

### 6. `PATCH /users/1` — CONFIRMED

- **Severity:** High
- **Source:** `openapi:/users/{userId} PATCH`
- **Test type:** write (BOPLA)
- **Object-ID endpoint:** yes
- **Baseline read as User A:** HTTP 200 (2 ms)
- **Write as User B:** HTTP 200 (3 ms)
- **Verify read as User A:** HTTP 200 (3 ms)
- **Changed fields:** `role`
- **Reason:** User B's write changed the 'role' field(s) of User A's object, verified by a follow-up read as User A. This is BOPLA (Broken Object Property Level Authorization).

**Baseline / verify read as User A:**

```bash
curl -s -X GET http://127.0.0.1:5000/users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'
```

**Write as User B:**

```bash
curl -s -X PATCH http://127.0.0.1:5000/users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>' -H 'Content-Type: application/json' --data '{"role": "admin"}'
```

### HackerOne-ready PoC

**Title:** Broken Object Property Level Authorization (BOPLA) on `PATCH /users/1` — User B can change User A's data

**Severity:** High

**Description:**
User B's write changed the 'role' field(s) of User A's object, verified by a follow-up read as User A. This is BOPLA (Broken Object Property Level Authorization). The endpoint does not check that the authenticated user owns
the object before applying the write, and the change persists.

**Steps to reproduce:**
1. Log in as User A and read the object, to record its state:
   `curl -s -X GET http://127.0.0.1:5000/users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
2. Log in as User B (a different, low-privilege user) and replay a
   write against the same object ID, only swapping the token:
   `curl -s -X PATCH http://127.0.0.1:5000/users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>' -H 'Content-Type: application/json' --data '{"role": "admin"}'`
3. Log in as User A again and read the object:
   `curl -s -X GET http://127.0.0.1:5000/users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
   Observe that the field(s) User B sent (`role`) now
   hold User B's values, instead of User A's original values.

**Note:** the curl commands above show `<TOKEN_A>` / `<TOKEN_B>`
instead of real tokens. Substitute your own token before replaying.

**Expected behaviour:** User B's write should be refused with
HTTP 403 (Forbidden) — the server must verify ownership before
applying a write, and must never let a user change another user's
fields, roles, or ownership.

**Impact:** An attacker with any low-privilege account can modify
another user's data by replaying a write against their object ID —
changing order status or amounts, escalating their own role, or
reassigning ownership. Unlike a read-only BOLA, the damage persists
in the database.

**Fix:** Enforce an ownership / authorisation check on every write
endpoint (server-side, before applying the change), allowlist the
fields a user may change (never accept `role`, `owner_id` or
`user_id` from the request body), and add a regression test that
replays User A's write as User B and asserts 403 / 404.

### 7. `PUT /orders/101` — CONFIRMED

- **Severity:** High
- **Source:** `openapi:/orders/{orderId} PUT`
- **Test type:** write (BOPLA)
- **Object-ID endpoint:** yes
- **Baseline read as User A:** HTTP 200 (2 ms)
- **Write as User B:** HTTP 200 (3 ms)
- **Verify read as User A:** HTTP 200 (3 ms)
- **Changed fields:** `status`
- **Reason:** User B's write changed the 'status' field(s) of User A's object, verified by a follow-up read as User A. This is BOPLA (Broken Object Property Level Authorization).

**Baseline / verify read as User A:**

```bash
curl -s -X GET http://127.0.0.1:5000/orders/101 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'
```

**Write as User B:**

```bash
curl -s -X PUT http://127.0.0.1:5000/orders/101 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>' -H 'Content-Type: application/json' --data '{"status": "shipped"}'
```

### HackerOne-ready PoC

**Title:** Broken Object Property Level Authorization (BOPLA) on `PUT /orders/101` — User B can change User A's data

**Severity:** High

**Description:**
User B's write changed the 'status' field(s) of User A's object, verified by a follow-up read as User A. This is BOPLA (Broken Object Property Level Authorization). The endpoint does not check that the authenticated user owns
the object before applying the write, and the change persists.

**Steps to reproduce:**
1. Log in as User A and read the object, to record its state:
   `curl -s -X GET http://127.0.0.1:5000/orders/101 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
2. Log in as User B (a different, low-privilege user) and replay a
   write against the same object ID, only swapping the token:
   `curl -s -X PUT http://127.0.0.1:5000/orders/101 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>' -H 'Content-Type: application/json' --data '{"status": "shipped"}'`
3. Log in as User A again and read the object:
   `curl -s -X GET http://127.0.0.1:5000/orders/101 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
   Observe that the field(s) User B sent (`status`) now
   hold User B's values, instead of User A's original values.

**Note:** the curl commands above show `<TOKEN_A>` / `<TOKEN_B>`
instead of real tokens. Substitute your own token before replaying.

**Expected behaviour:** User B's write should be refused with
HTTP 403 (Forbidden) — the server must verify ownership before
applying a write, and must never let a user change another user's
fields, roles, or ownership.

**Impact:** An attacker with any low-privilege account can modify
another user's data by replaying a write against their object ID —
changing order status or amounts, escalating their own role, or
reassigning ownership. Unlike a read-only BOLA, the damage persists
in the database.

**Fix:** Enforce an ownership / authorisation check on every write
endpoint (server-side, before applying the change), allowlist the
fields a user may change (never accept `role`, `owner_id` or
`user_id` from the request body), and add a regression test that
replays User A's write as User B and asserts 403 / 404.

## Safety

This report was produced by broken0bject in lab-only mode against a localhost target, read-only by default. Write findings (BOPLA) only exist when the run used `--allow-write` in a lab: writes mutate lab data, so restart the demo API between runs for a clean state, and never use `--allow-write` outside a lab you own. Do not replay these commands against a real system without written permission. Reports are redacted by design: no tokens and no response bodies are written to the report files.
