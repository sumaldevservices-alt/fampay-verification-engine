 <div align="center">

# ⚡ FamPay & UPI Payment Verification Engine

### **V7.1 — Ultra-Fast Automated Payment Verification Gateway**

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0%2B-black?style=for-the-badge&logo=flask)](https://flask.palletsprojects.com/)
[![Deployment](https://img.shields.io/badge/Deployment-VPS%20%7C%20Vercel-black?style=for-the-badge&logo=vercel)](https://vercel.com/)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)
[![Version](https://img.shields.io/badge/Version-7.1-blueviolet?style=for-the-badge)]()

**A high-performance payment verification gateway designed for automated UPI transaction matching, concurrent email scanning, duplicate transaction protection, and real-time notifications.**

[🚀 Quick Deploy](#-quick-deployment) • [⚙️ Configuration](#-environment-configuration) • [📡 API Docs](#-api-documentation) • [🛠️ VPS Setup](#️-ubuntu-vps-deployment) • [🔐 Security](#-security)

<br/>

**Repository**

[sumaldevservices-alt/fampay-verification-engine](https://github.com/sumaldevservices-alt/fampay-verification-engine)

</div>

---

## ✨ Overview

The **FamPay & UPI Payment Verification Engine v7.1** is an automated payment verification system built using Python and Flask.

It is designed to simplify payment verification by checking transaction information against authorized payment notification emails.

### ⚡ Core Features

| Feature | Description |
|---|---|
| ⚡ Parallel Scanning | Concurrent scanning across configured email accounts |
| 💾 Smart Cache | In-memory caching to reduce repeated IMAP requests |
| 🎯 UTR Matching | Transaction reference and amount matching |
| 🛡️ Duplicate Protection | Prevents reuse of previously verified UTRs |
| 🚀 Fast Responses | Optimized matching and early-exit processing |
| 📩 Telegram Alerts | Automated payment notifications |
| 🔔 Webhook Support | External application integration |
| 🔐 Security Headers | HTTP security headers and CSP |
| ⏱️ Rate Limiting | Configurable request throttling |

*Performance depends on email provider response times, network latency, account count, and deployment resources. Security protections require persistent storage and appropriate production configuration.*

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    A["Client / Checkout"] --> B["Flask API Gateway"]
    B --> C{"Request Validation"}
    C -->|Invalid| D["Reject Request"]
    C -->|Valid| E["Duplicate UTR Check"]
    E -->|Duplicate| F["Reject Duplicate"]
    E -->|New| G["Email Cache"]
    G -->|Cache Hit| H["Transaction Matching"]
    G -->|Cache Miss| I["Concurrent IMAP Scan"]
    I --> H
    H -->|Match Found| J["Persist Verified Transaction"]
    H -->|No Match| K["Payment Not Found"]
    J --> L["Telegram / Webhook Notification"]
    J --> M["Success Response"]
```

---

## 🚀 Quick Deployment

### 1. Clone Repository

```bash
git clone https://github.com/sumaldevservices-alt/fampay-verification-engine.git

cd fampay-verification-engine
```

### 2. Create Virtual Environment

```bash
python -m venv venv
```

**Linux / Ubuntu:**

```bash
source venv/bin/activate
```

**Windows:**

```powershell
venv\Scripts\activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure Environment

Create a `.env` file in the project directory and configure your credentials.

---

## ⚙️ Environment Configuration

| Variable | Description |
|---|---|
| `RECEIVER_EMAIL` | Authorized payment notification email |
| `RECEIVER_PASSWORD` | Gmail App Password |
| `JWT_SECRET` | Strong random JWT signing secret |
| `ADMIN_PASSWORD_HASH` | Securely generated admin password hash |
| `TELEGRAM_BOT_TOKEN` | Telegram bot notification token |
| `TELEGRAM_CHAT_ID` | Authorized notification destination |

**Important:** Never commit `.env` files, real credentials, app passwords, or bot tokens to GitHub.

Use `.env.example` for documentation and add `.env` to `.gitignore`.

---

## 🛠️ Ubuntu VPS Deployment

### Install and prepare

```bash
sudo apt update

sudo apt install -y python3 python3-pip python3-venv

git clone https://github.com/sumaldevservices-alt/fampay-verification-engine.git /var/www/upi-gateway

cd /var/www/upi-gateway

python3 -m venv venv

source venv/bin/activate

pip install -r requirements.txt
```

### Run with Gunicorn

```bash
gunicorn -w 4 -b 127.0.0.1:8000 app:app
```

For production, configure a reverse proxy such as Nginx with HTTPS, and manage the application through systemd.

---

## 📡 API Documentation

### 1. Verify Payment

**Endpoint:** `POST /api/verify`

**Content-Type:** `application/json`

Example request:

```bash
curl -X POST "https://your-domain.com/api/verify" \
-H "Content-Type: application/json" \
-d '{
  "txn_id": "412345678901",
  "amount": "99"
}'
```

Example response:

```json
{
  "status": "success",
  "message": "Payment Verified Successfully!",
  "utr": "412345678901",
  "confidence": 95,
  "response_time_ms": 342.5
}
```

*Example response only. Actual fields and values depend on the implementation.*

### 2. Health Check

**Endpoint:** `GET /api/healthz`

Returns application health and available diagnostic information.

---

## 🔐 Security & Reliability

Security features to configure and validate before production:

- **Request Validation:** Validate UTR, amount, and request structure.
- **Anti-Replay Protection:** Enforce unique transaction IDs.
- **Rate Limiting:** Limit excessive API requests.
- **HMAC Webhooks:** Sign outgoing webhook requests using SHA-256.
- **Secure Authentication:** Protect admin endpoints using proper authentication.
- **HTTPS:** Encrypt communication between clients and gateway.
- **Persistent Storage:** Store verified UTRs in a transactional database.
- **Secret Management:** Keep all credentials outside source control.

**Production note:** In-memory caches and UTR stores are not sufficient for multi-worker or serverless deployments. Use a shared persistent database with unique constraints and atomic transactions to prevent duplicate verification across instances.

---

## 📁 Repository

**Official GitHub Repository:**

https://github.com/sumaldevservices-alt/fampay-verification-engine

Clone directly:

```bash
git clone https://github.com/sumaldevservices-alt/fampay-verification-engine.git
```

---

## 📜 License

This project is distributed under the **MIT License**.

See [LICENSE](LICENSE) for details.

---

<div align="center">

### ⚡ Built for Speed. Designed for Automation.

**FamPay & UPI Payment Verification Engine v7.1**

Developed by **Sumal Dev Services**

[GitHub Repository](https://github.com/sumaldevservices-alt/fampay-verification-engine)

</div>
