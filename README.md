# D6 — Tenant-Isolated Full-Stack AI Notes App (Personal Lab Demo)

**Label:** Reproducible personal lab demonstration (zero client data, zero external keys required).

## What it proves (DEMOS.md D6 acceptance criteria)
1. **Strict tenant isolation:** signed HMAC session tokens; every query filters by `owner_id = ?`; anonymous `GET /api/notes` returns HTTP `401` (0 rows); User B sees 0 of User A's notes and gets `404` on direct ID lookup.
2. **Zero secrets in client code:** server-side AI summary route; browser HTML/JS contains 0 model keys and 0 `innerHTML` sinks (uses `textContent` + strict CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`).
3. **Zero scanner findings:** verified clean by [`ai-app-security-check`](https://github.com/mikebillnova-create/ai-app-security-check) (`0` findings).

## Run & verify (< 5 seconds)
```bash
python3 app.py --selftest
```
