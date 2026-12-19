<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=gradient&customColorList=10,15,20,25,30&height=210&section=header&text=FamPay%20Verification%20Engine&fontSize=44&fontColor=ffffff&fontAlignY=38&desc=payment%20notification%20verification%20%C2%B7%20Flask%20%C2%B7%20SQLite&descAlignY=60&descAlign=50&animation=twinkling" width="100%" alt="FamPay Verification Engine banner" />

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&amp;weight=800&amp;size=30&amp;pause=900&amp;color=55D6BE&amp;center=true&amp;vCenter=true&amp;width=900&amp;height=80&amp;lines=FamPay+%2B+UPI+Payment+Verifier;Exact+UTR+%2B+Amount+Matching;Flask+%E2%80%A2+SQLite+%E2%80%A2+Python" alt="Animated title: FamPay and UPI Payment Verifier" />

### A tiny Flask service for checking payment notification emails

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-111111?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Tests](https://img.shields.io/badge/Tests-16%20passing-1F9D76?style=for-the-badge)](#tests)
[![License](https://img.shields.io/badge/License-MIT-8B5CF6?style=for-the-badge)](LICENSE)

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Fsumaldevservices-alt%2Ffampay-verification-engine)

**Read the Vercel warning below before using real transactions.** The button is for a demo deployment, not a durable payment-verification system.

[Features](#-what-it-does) · [Quick start](#-quick-start) · [Vercel demo](#-deploy-a-demo-to-vercel) · [VPS deployment](#-deploy-to-a-vps) · [API](#-api) · [Security](#-security-and-deployment-notes)

</div>

---

## ⚡ What it does

The app scans recent Gmail payment-notification messages and checks whether the submitted transaction reference and amount appear together in a message. It normalizes separators in the transaction reference, uses exact matching rather than fuzzy guesses, and compares monetary values without dropping cents.

Other safeguards include a short-lived email cache, parallel scans across configured inboxes, synchronized rate limiting, bcrypt-protected admin login, signed short-lived JWTs, and atomic local duplicate claims with SQLite.

> **Payment safety:** an email is not authoritative proof that funds settled. For real checkout decisions, verify against the payment provider’s API or a signed provider webhook. Use this project as a convenience/demo unless you have independently validated the provider and deployment design.

## 🚀 Quick start

You need Python 3.12 or newer and a Gmail app password for a mailbox that receives the payment notifications.

```bash
git clone https://github.com/sumaldevservices-alt/fampay-verification-engine.git
cd fampay-verification-engine
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env               # Windows PowerShell: Copy-Item .env.example .env
```

Open `.env` and set `RECEIVER_EMAIL` and `RECEIVER_PASSWORD`. For admin tools, generate a random signing key and a bcrypt password hash:

```bash
python -c 'import secrets; print(secrets.token_urlsafe(48))'
python -c 'import bcrypt, getpass; print(bcrypt.hashpw(getpass.getpass("Admin password: ").encode(), bcrypt.gensalt()).decode())'
```

Put those outputs in `JWT_SECRET` and `ADMIN_PASSWORD_HASH`. The password prompt does not echo the password. `.env` is ignored by Git; never commit it or paste secrets into issues.

Start the app:

```bash
python app.py
```

Open [http://localhost:8000](http://localhost:8000). The local SQLite file defaults to `verification.sqlite3` in the current directory. Set `DATABASE_PATH` to another writable, durable file path when needed.

## 🌐 Deploy a demo to Vercel

Vercel’s current Flask runtime detects a Flask app exported as `app` from `app.py`, and installs packages from `requirements.txt`. This repository includes that entrypoint and a small `vercel.json` configuration. See Vercel’s [Flask deployment guide](https://vercel.com/docs/frameworks/backend/flask) and [Python runtime guide](https://vercel.com/docs/functions/runtimes/python).

1. Click **Deploy with Vercel** above, or open Vercel and choose **New Project → Import Git Repository**.
2. Import `sumaldevservices-alt/fampay-verification-engine`. Keep the project root at the repository root. The Flask preset should be detected automatically; leave the build and output settings at their defaults.
3. In **Project → Settings → Environment Variables**, add the variables below. Add secrets through the dashboard, not to GitHub.
4. Deploy. Check the deployment URL and open `/api/healthz`; a healthy response should show `{"status":"ok"}`.

The repository’s `.vercelignore` keeps local environment files, SQLite data, virtual environments, and tests out of CLI uploads. For a command-line preview, install the [Vercel CLI](https://vercel.com/docs/cli), run `vercel login` and `vercel link`, then deploy with `vercel deploy`. After checking the preview, use `vercel deploy --prod` to publish it. See Vercel’s [CLI deployment workflow](https://vercel.com/docs/projects/deploy-from-cli).

For a **throwaway demo only**, set:

```text
DATABASE_PATH=/tmp/verification.sqlite3
RECEIVER_EMAIL=your-notification-inbox@example.com
RECEIVER_PASSWORD=your-new-gmail-app-password
```

`JWT_SECRET` and `ADMIN_PASSWORD_HASH` are needed only for admin login. Generate them as shown in [Quick start](#-quick-start). Add optional Telegram and webhook variables only if you use those integrations.

### Important: Vercel is demo-only for this SQLite build

Vercel Functions have a read-only filesystem apart from temporary `/tmp` storage. `/tmp` belongs to an individual function instance and is not shared with other instances; it is also not durable after an instance stops. That means a SQLite database there can disappear or differ between instances, so duplicate prevention cannot be trusted for real payments. Vercel documents this filesystem limitation in its [Python runtime guide](https://vercel.com/docs/functions/runtimes#file-system-support).

This repository does **not** yet include a hosted PostgreSQL or other shared-database adapter. Do not treat the demo deployment as durable, multi-instance, or payment-safe. For real use, run on a single host with a durable SQLite file, or first add a managed database adapter with a unique constraint and a distributed rate limiter.

## 🖥️ Deploy to a VPS

A VPS with persistent disk is the simplest currently supported production-like deployment shape. Put secrets in the host’s secret manager or a protected `.env` file, and point SQLite to a durable directory writable by the service account.

```bash
sudo mkdir -p /var/lib/fampay-verifier
sudo chown "$USER":"$USER" /var/lib/fampay-verifier
# In .env, set DATABASE_PATH=/var/lib/fampay-verifier/verified.sqlite3

gunicorn --workers 1 --threads 4 --bind 127.0.0.1:8000 app:app
```

Put Nginx or another HTTPS reverse proxy in front of Gunicorn. Keep the SQLite file on persistent disk and back it up securely. Use a single Gunicorn worker if you need one shared in-process rate limiter; SQLite’s unique constraint still protects duplicate claims between local workers that share the same database file.

## 📡 API

### Verify a payment

`POST /api/verify`

The browser UI sends transaction IDs in a JSON body, not a URL, to avoid exposing them in URL access logs.

```bash
curl -X POST https://your-domain.example/api/verify \
  -H 'Content-Type: application/json' \
  -d '{"txn_id":"412345678901","amount":"99.00"}'
```

Transaction IDs must normalize to 8–22 letters or digits. Amounts must be positive and have at most two decimal places. The service returns success only when an exact normalized reference and matching amount are found in a recent email. It does not return mailbox addresses.

### Health check

`GET /api/healthz` checks that the app can access its configured SQLite file. It returns a minimal status and does not reveal mailbox or transaction counts.

### Admin

`POST /api/auth/login` accepts `{"password":"..."}` and returns a short-lived JWT when bcrypt and JWT secrets are configured correctly. Send it as `Authorization: Bearer <token>` to `GET /api/admin/stats`.

## 🧪 Tests

The regression suite uses fake IMAP responses and temporary SQLite databases. It does not contact Gmail or send notifications.

```bash
python -m unittest discover -s tests -v
```

## 🔐 Security and deployment notes

- Earlier repository history contained a mailbox credential and weak auth defaults. If that mailbox password was real, revoke it and create a new app password. Removing it from the latest source does not erase old commits.
- Use a mailbox dedicated to payment notifications and grant the minimum access needed.
- Keep `JWT_SECRET`, mailbox passwords, Telegram tokens, and webhook secrets outside source control.
- CORS is disabled by default. Set `ALLOWED_ORIGINS` to exact origins only if a separate browser frontend needs cross-origin access.
- The email cache and rate limiter are process-local. Behind a proxy, make sure the app receives the real client IP from a trusted proxy; arbitrary forwarding headers are ignored.
- A single host with persistent SQLite is supported; serverless or multi-region execution needs shared durable storage before duplicate protection can be relied on.

## 🔗 References

- [Deploy a Flask app on Vercel](https://vercel.com/docs/frameworks/backend/flask)
- [Python runtime and filesystem behavior](https://vercel.com/docs/functions/runtimes/python)
- [Vercel CLI deployment workflow](https://vercel.com/docs/projects/deploy-from-cli)
- [Flask documentation](https://flask.palletsprojects.com/)

---

<div align="center">

**Built for readable verification. Designed to fail closed.**

</div>
