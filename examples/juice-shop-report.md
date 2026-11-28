# broken0bject Report — BOLA / IDOR Replay

- **Target (lab only):** `http://127.0.0.1:3000`
- **Spec:** `examples/juice-shop-openapi.yaml`
- **Generated:** 2026-11-28 03:40 UTC
- **Endpoints tested:** 3
- **CONFIRMED BOLA:** 2 | **SAFE:** 0 | **REVIEW:** 1

- **Redaction:** curl commands in this report show `<TOKEN_A>` / `<TOKEN_B>` instead of real tokens — substitute your own token before replaying. Response bodies are never included in this report, only their lengths and whether they matched.

## Summary

| Endpoint | Type | Verdict | Severity | A | B |
|---|---|---|---|---|---|
| `GET /rest/basket/1` | read | **CONFIRMED** | High | 200 | 200 |
| `GET /api/Users/1` | read | **CONFIRMED** | High | 200 | 200 |
| `GET /api/Users` | read | **REVIEW** | Medium | 200 | 200 |

## Findings

### 1. `GET /rest/basket/1` — CONFIRMED

- **Severity:** High
- **Source:** `openapi:/rest/basket/{id} GET`
- **Test type:** read (BOLA)
- **Object-ID endpoint:** yes
- **User A:** HTTP 200 (61 ms)
- **User B:** HTTP 200 (37 ms)
- **Reason:** User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR.

**Replay as User A:**

```bash
curl -s -X GET http://127.0.0.1:3000/rest/basket/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'
```

**Replay as User B:**

```bash
curl -s -X GET http://127.0.0.1:3000/rest/basket/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'
```

### HackerOne-ready PoC

**Title:** Broken Access Control (BOLA/IDOR) on `GET /rest/basket/1` — User B can access User A's data

**Severity:** High

**Description:**
User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR. The endpoint does not check that the authenticated user owns
the requested object before returning it.

**Steps to reproduce:**
1. Log in as User A and request the object:
   `curl -s -X GET http://127.0.0.1:3000/rest/basket/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
2. Log in as User B (a different, low-privilege user) and replay the
   exact same request, only swapping the token:
   `curl -s -X GET http://127.0.0.1:3000/rest/basket/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'`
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

### 2. `GET /api/Users/1` — CONFIRMED

- **Severity:** High
- **Source:** `openapi:/api/Users/{id} GET`
- **Test type:** read (BOLA)
- **Object-ID endpoint:** yes
- **User A:** HTTP 200 (41 ms)
- **User B:** HTTP 200 (44 ms)
- **Reason:** User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR.

**Replay as User A:**

```bash
curl -s -X GET http://127.0.0.1:3000/api/Users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'
```

**Replay as User B:**

```bash
curl -s -X GET http://127.0.0.1:3000/api/Users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'
```

### HackerOne-ready PoC

**Title:** Broken Access Control (BOLA/IDOR) on `GET /api/Users/1` — User B can access User A's data

**Severity:** High

**Description:**
User B received the same object data as User A for User A's object ID (HTTP 200, bodies identical after normalisation). This is BOLA / IDOR. The endpoint does not check that the authenticated user owns
the requested object before returning it.

**Steps to reproduce:**
1. Log in as User A and request the object:
   `curl -s -X GET http://127.0.0.1:3000/api/Users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
2. Log in as User B (a different, low-privilege user) and replay the
   exact same request, only swapping the token:
   `curl -s -X GET http://127.0.0.1:3000/api/Users/1 -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'`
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

### 3. `GET /api/Users` — REVIEW

- **Severity:** Medium
- **Source:** `openapi:/api/Users GET`
- **Test type:** read (BOLA)
- **Object-ID endpoint:** no
- **User A:** HTTP 200 (46 ms)
- **User B:** HTTP 200 (50 ms)
- **Reason:** Both users got the same response on a non-object endpoint. Likely public / shared data — verify before closing.

**Replay as User A:**

```bash
curl -s -X GET http://127.0.0.1:3000/api/Users -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'
```

**Replay as User B:**

```bash
curl -s -X GET http://127.0.0.1:3000/api/Users -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'
```

### HackerOne-ready PoC

**Title:** Broken Access Control (BOLA/IDOR) on `GET /api/Users` — User B can access User A's data

**Severity:** Medium

**Description:**
Both users got the same response on a non-object endpoint. Likely public / shared data — verify before closing. The endpoint does not check that the authenticated user owns
the requested object before returning it.

**Steps to reproduce:**
1. Log in as User A and request the object:
   `curl -s -X GET http://127.0.0.1:3000/api/Users -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_A>'`
2. Log in as User B (a different, low-privilege user) and replay the
   exact same request, only swapping the token:
   `curl -s -X GET http://127.0.0.1:3000/api/Users -H 'Accept: application/json' -H 'Authorization: Bearer <TOKEN_B>'`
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

## Safety

This report was produced by broken0bject in lab-only mode against a localhost target, read-only by default. Write findings (BOPLA) only exist when the run used `--allow-write` in a lab: writes mutate lab data, so restart the demo API between runs for a clean state, and never use `--allow-write` outside a lab you own. Do not replay these commands against a real system without written permission. Reports are redacted by design: no tokens and no response bodies are written to the report files.
