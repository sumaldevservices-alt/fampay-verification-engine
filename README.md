# FamPay / UPI Payment Verification Engine

A Flask service that checks a submitted transaction reference and amount against recent payment-notification emails in Gmail accounts configured by the operator. It uses exact reference matching, context-aware amount matching, a short in-memory email cache, and an SQLite unique constraint for local duplicate claims.

> **Important:** Email-based matching is not proof of settlement. For money-moving or high-value workflows, use the payment provider’s authoritative API or signed webhook as the source of truth. Treat email verification as a convenience signal only.
>
> **Credential incident:** Earlier repository versions included a mailbox credential and weak authentication defaults. If that mailbox credential was ever valid, revoke it and issue a new app password immediately. Removing a secret from the latest source does not remove it from Git history; rotate it regardless.

## What changed in v8

- Removed committed/default mailbox credentials and weak admin/JWT secrets.
- Removed unsigned base64 JWT fallback; admin login requires PyJWT, a JWT signing secret, and a bcrypt password hash.
- Replaced fuzzy and substring UTR matching with exact normalized matching and strict input validation.
- Replaced integer/truncated amount matching with decimal-safe currency/label matching.
- Replaced malformed IMAP search criteria with a valid date-only search and stopped holding the shared cache lock during network calls.
- Added atomic SQLite UTR claims, privacy-safe health output, safer CORS defaults, spoof-resistant client IP handling, and a bounded, synchronized in-process rate limiter.
- Added regression tests for the security and correctness issues above.

## Requirements and local setup

Python 3.10 or newer is recommended.

```bash
git clone https://github.com/sumaldevservices-alt/fampay-verification-engine.git
cd fampay-verification-engine
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set the values in `.env` using a secret manager for deployed environments. Generate a signing key and bcrypt hash locally; the password is entered without being echoed:

```bash
python -c 'import secrets; print(secrets.token_urlsafe(48))'
python -c 'import bcrypt, getpass; print(bcrypt.hashpw(getpass.getpass("Admin password: ").encode(), bcrypt.gensalt()).decode())'
```

Set the output of the first command as `JWT_SECRET` and the second as `ADMIN_PASSWORD_HASH`. Configure `RECEIVER_EMAIL` and a newly issued Gmail app password in `RECEIVER_PASSWORD`. Never commit `.env` or include secrets in issue reports.

Run locally:

```bash
python app.py
```

The default SQLite file is `verification.sqlite3` in the current working directory. Set `DATABASE_PATH` to a durable path writable by the service account. Back up this database securely; it contains transaction references and amounts.

For a single-host VPS, run behind an HTTPS reverse proxy with a persistent writable database directory, for example:

```bash
gunicorn --workers 2 --threads 4 --bind 127.0.0.1:8000 app:app
```

## Configuration

| Variable | Purpose |
|---|---|
| `RECEIVER_EMAIL`, `RECEIVER_PASSWORD` | Primary Gmail mailbox and app password. No built-in account is configured. |
| `EXTRA_EMAILS` | Optional comma-separated `email:app-password` pairs. |
| `DATABASE_PATH` | SQLite database file path; use a durable disk for a single host or shared SQLite-capable filesystem. |
| `JWT_SECRET` | Random secret used to sign short-lived admin JWTs. Required for admin login. |
| `ADMIN_PASSWORD_HASH` | bcrypt hash only; plaintext and SHA-256 passwords are rejected. |
| `SCAN_WINDOW_MIN` | How far back to scan for email (default 15; maximum 10,080 minutes). |
| `MAX_EMAILS` | Maximum messages to inspect (default 30; maximum 500). |
| `MAX_WORKERS` | Parallel account scans (default 4; maximum 16). |
| `CACHE_TTL_SEC` | In-process email cache lifetime (default 30 seconds). |
| `RATE_LIMIT_MAX` | Per-client verification requests per 15-minute window (default 60). |
| `ALLOWED_ORIGINS` | Optional comma-separated browser origins. Empty by default; same-origin UI works without CORS. |
| `IP_WHITELIST`, `IP_BLACKLIST` | Optional comma-separated source IPs. Forwarded headers are not trusted. |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Optional payment success alert destination. |
| `WEBHOOK_URL`, `WEBHOOK_SECRET` | Optional webhook destination and HMAC-SHA256 signing secret. Webhook delivery is skipped unless both are set. |

The rate limiter and email cache are process-local. In a reverse-proxy deployment, configure the proxy/network so the app receives the correct client address at the socket layer; do not trust arbitrary `X-Forwarded-For` headers.

## API

### `POST /api/verify`

Transaction references are sent in JSON, not URL query parameters, to reduce exposure in access logs.

```bash
curl -X POST http://localhost:8000/api/verify \
  -H 'Content-Type: application/json' \
  -d '{"txn_id":"412345678901","amount":"99.00"}'
```

The transaction ID must normalize to 8–22 letters or digits. Amounts must be positive and have at most two decimal places. A success response contains `status`, `message`, normalized `utr`, `confidence`, and `response_time_ms`; mailbox addresses are never returned. A UTR already claimed in the configured database is rejected.

### `GET /api/healthz`

Returns a minimal health status and checks that SQLite is accessible. It does not reveal mailbox counts or transaction totals.

### Admin endpoints

`POST /api/auth/login` accepts `{"password":"..."}` and returns a short-lived signed JWT when correctly configured. Send it as `Authorization: Bearer <token>` to `GET /api/admin/stats`. Admin stats require the JWT and database access.

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests use fake IMAP input and temporary SQLite databases; they do not connect to Gmail or send notifications.

## Deployment limitations

Gunicorn can run the app on a single VPS. For local multi-worker deployments, SQLite’s unique constraint provides atomic duplicate claims when all workers use the same durable database file. The in-process rate limiter/cache are still per worker.

The included `vercel.json` is retained for compatibility, but **a local SQLite file on serverless/ephemeral storage is not a cross-instance durable database**. Do not rely on duplicate prevention there. Before using a multi-instance serverless deployment for real transactions, replace `storage.py` with a managed database adapter that supports transactions/unique constraints and use a distributed rate limiter. This repository does not yet include that adapter.

Also ensure that the mailbox, JWT, admin hash, webhook, and Telegram secrets are rotated and stored outside source control. HTTPS and least-privilege mailbox access are required for any deployment.
