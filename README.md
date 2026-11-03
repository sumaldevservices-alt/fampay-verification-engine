<div align="center">

⚡ UPI & FamPay Payment Verifier Gateway v7.1
The Ultra-Fast, Production-Ready Automated Payment Verification Engine

![Python Version](https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python&logoColor=white) ![Flask](https://img.shields.io/badge/Flask-3.0%2B-black?style=for-the-badge&logo=flask&logoColor=white) ![Vercel Deployment](https://img.shields.io/badge/Vercel-Serverless-black?style=for-the-badge&logo=vercel&logoColor=white) ![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge) ![GitHub Repository](https://img.shields.io/badge/GitHub-Repository-181717?style=for-the-badge&logo=github) ![Status](https://img.shields.io/badge/Status-Production%20Ready-success?style=for-the-badge)

Automated UPI & FamPay payment verification with concurrent multi-account scanning, intelligent caching, duplicate transaction protection, and instant Telegram/Webhook notifications.

🚀 Quick Deploy • ⚙️ Configuration • 🛠️ VPS Setup • 📡 API Reference

</div>

✨ What Makes v7.1 Ultra-Fast?
Feature	Description	Benefit
⚡ Parallel Multi-Account Scanning	Scans primary and additional Gmail accounts simultaneously using ThreadPoolExecutor.	Faster verification
💾 Smart 30-Second Email Cache	Caches IMAP search results to minimize redundant server requests.	Reduced latency
🎯 Precompiled Regex Engines	Precompiled UTR and transaction amount patterns.	Efficient extraction
🛑 Early-Exit Optimization	Stops scanning when a valid matching transaction is found.	Faster responses
🛡️ Anti-Replay Protection	Tracks verified transaction references to prevent duplicate approvals.	Safer processing
🏛️ Architecture Flow
mermaid
graph TD
    A[Client App / Checkout] -->|POST /api/verify| B(Flask Gateway v7.1)
    B -->|Check Verified UTR Store| C{Already Verified?}
    C -->|Yes| D[Return Duplicate Error]
    C -->|No| E[Check 30s Email Cache]
    E -->|Cache Miss| F[Concurrent ThreadPool IMAP Scan]
    E -->|Cache Hit| G[Match Amount & UTR]
    F --> G
    G -->|Match Found| H[Store Verified Transaction]
    H -->|Notification| I[Telegram & Webhook]
    H --> J[Return Success & Response Time]
    G -->|No Match| K[Return Not Found]

🚀 Quick Deploy to Vercel

Deploy the project using your actual GitHub repository:

![Deploy with Vercel](https://vercel.com/button)

GitHub Repository:

https://github.com/sumaldevservices-alt/fampay-verification-engine.git

⚙️ Environment Variables

Configure the following environment variables in your Vercel project:

Variable Name	Description	Example
RECEIVER_EMAIL	Gmail account receiving payment alerts	your-email@gmail.com
RECEIVER_PASSWORD	Gmail App Password	your-app-password
JWT_SECRET	Secret key for JWT authentication	your-secure-random-secret
ADMIN_PASSWORD_HASH	Hashed admin password	your-password-hash
TELEGRAM_BOT_TOKEN	Telegram Bot API token	your-bot-token
TELEGRAM_CHAT_ID	Telegram notification chat ID	your-chat-id

Important: Never commit real passwords, API tokens, or private credentials to GitHub.

🛠️ Deploy on a VPS (Ubuntu)

For traditional Linux VPS deployment using Gunicorn and Systemd:

1. Clone Repository
bash
git clone https://github.com/sumaldevservices-alt/fampay-verification-engine.git /var/www/upi-gateway

cd /var/www/upi-gateway

2. Setup Python Environment
bash
sudo apt update
sudo apt install python3 python3-venv python3-pip -y

python3 -m venv venv

source venv/bin/activate

pip install -r requirements.txt

3. Configure Environment

Create an environment configuration file:

bash
nano .env


Add your actual configuration values:

env
RECEIVER_EMAIL=your-email@gmail.com
RECEIVER_PASSWORD=your-app-password
JWT_SECRET=your-secure-random-secret
TELEGRAM_BOT_TOKEN=your-bot-token
TELEGRAM_CHAT_ID=your-chat-id


Ensure .env is excluded from Git using .gitignore.

4. Configure Systemd
bash
sudo nano /etc/systemd/system/upigateway.service


Example configuration:

ini
[Unit]
Description=UPI Payment Verifier Gateway v7.1
After=network.target

[Service]
User=ubuntu
WorkingDirectory=/var/www/upi-gateway
ExecStart=/var/www/upi-gateway/venv/bin/gunicorn -w 4 -b 127.0.0.1:8000 app:app
Restart=always

[Install]
WantedBy=multi-user.target

5. Start the Service
bash
sudo systemctl daemon-reload

sudo systemctl enable upigateway

sudo systemctl start upigateway

sudo systemctl status upigateway

📡 API Reference
1. Verify Payment
Endpoint: POST /api/verify
Parameters: txn_id (UTR number), amount (Transaction amount in ₹).

Example Request:

bash
curl -X POST "https://your-domain.vercel.app/api/verify" \
     -H "Content-Type: application/json" \
     -d '{"txn_id": "412345678901", "amount": "99"}'


Example Response:

json
{
  "status": "success",
  "message": "Payment Verified Successfully!",
  "utr": "412345678901",
  "confidence": 95,
  "account": "your-email@gmail.com",
  "response_time_ms": 342.5
}


Note: API fields and response formats should match the actual implementation.

2. Health Check
Endpoint: GET /api/healthz
Purpose: Checks gateway availability and reports supported system health information.
🔒 Security & Compliance
JWT Authentication: Token-based authentication for protected API operations.
Rate Limiting: Configurable request throttling to reduce abuse.
HMAC Webhook Signatures: SHA-256 HMAC signatures for webhook integrity verification.
Security Headers: CSP, HSTS, and other recommended HTTP security headers.
Duplicate Protection: Prevents repeated transaction approvals.
Credential Protection: Sensitive configuration stored in environment variables.
📦 Technology Stack
Technology	Purpose
Python 3.8+	Core backend
Flask	REST API framework
ThreadPoolExecutor	Concurrent processing
IMAP	Email transaction monitoring
Regex & Difflib	UTR extraction and matching
JWT & bcrypt	Authentication
HMAC-SHA256	Webhook integrity
Telegram Bot API	Real-time notifications
Vercel / Gunicorn	Deployment
📝 License

This project is licensed under the MIT License.

Copyright (c) 2026 Sumal Dev Services.

See the LICENSE file for details.

👨‍💻 Developer & Repository

Sumal Dev Services

GitHub: https://github.com/sumaldevservices-alt
Repository: https://github.com/sumaldevservices-alt/fampay-verification-engine
Clone URL: https://github.com/sumaldevservices-alt/fampay-verification-engine.git

<div align="center">

⚡ Built for Speed. Designed for Reliability. Engineered for Automation.

© 2026 Sumal Dev Services. All Rights Reserved.

⭐ If you find this project useful, consider giving it a star on GitHub!

</div>
