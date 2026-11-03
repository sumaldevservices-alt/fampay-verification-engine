"""
UPI Payment Verifier v7.1 — ⚡ ULTRA-FAST EDITION (Production Ready)
===================================================================
• Concurrent multi-account scanning (ThreadPoolExecutor)
• Smart email caching (30s TTL)
• Precompiled UTR & amount regex patterns
• Early-exit optimization
• Anti-replay / double-spend protection
• Telegram & HMAC Webhook alerts
• Dual deployment ready (Vercel Serverless + VPS Gunicorn)
"""

from __future__ import annotations

import re, os, time, hmac, hashlib, base64, json, uuid, html as html_mod
import imaplib, email, email.utils, datetime, difflib, logging
from html.parser import HTMLParser
from functools import wraps, lru_cache
from typing import Any
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock

from flask import Flask, request, jsonify, render_template_string, g, Response

# ── Optional Dependencies ──────────────────────────────────────────────
try:
    import jwt as _jwt
    HAS_JWT = True
except ImportError:
    HAS_JWT = False

try:
    import pyotp
    HAS_TOTP = True
except ImportError:
    HAS_TOTP = False

try:
    import bcrypt as _bcrypt
    HAS_BCRYPT = True
except ImportError:
    HAS_BCRYPT = False

try:
    import requests as _requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

# ═══════════════════════════════════════════════════════════════════════════
#  APP & CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

app = Flask(__name__)
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("upi-verifier-v7.1-fast")

CFG = {
    "receiver_email":    os.getenv("RECEIVER_EMAIL", "sumal.dev.services@gmail.com"),
    "receiver_password": os.getenv("RECEIVER_PASSWORD", "tbmq nter xfxe nyee"),
    "extra_emails":      os.getenv("EXTRA_EMAILS", ""),
    "jwt_secret":        os.getenv("JWT_SECRET", "CHANGE_ME_in_vercel_env_vars_v7"),
    "admin_pw_hash":     os.getenv("ADMIN_PASSWORD_HASH", "sumal@1989"),
    "totp_secret":       os.getenv("TOTP_SECRET", ""),
    "tg_token":          os.getenv("TELEGRAM_BOT_TOKEN", ""),
    "tg_chat":           os.getenv("TELEGRAM_CHAT_ID", ""),
    "webhook_secret":    os.getenv("WEBHOOK_SECRET", "wh-secret-change-me"),
    "webhook_url":       os.getenv("WEBHOOK_URL", ""),
    "allowed_origins":   [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",") if o.strip()],
    "ip_whitelist":      [i.strip() for i in os.getenv("IP_WHITELIST", "").split(",") if i.strip()],
    "ip_blacklist":      [i.strip() for i in os.getenv("IP_BLACKLIST", "").split(",") if i.strip()],
    "scan_min":          int(os.getenv("SCAN_WINDOW_MIN", "15")),
    "max_emails":        int(os.getenv("MAX_EMAILS", "30")),
    "rate_max":          int(os.getenv("RATE_LIMIT_MAX", "60")),
    "cache_ttl":         int(os.getenv("CACHE_TTL_SEC", "30")),
    "max_workers":       int(os.getenv("MAX_WORKERS", "4")),
}

def _get_accounts() -> list[tuple[str, str]]:
    accounts = []
    if CFG["receiver_email"] and CFG["receiver_password"]:
        accounts.append((CFG["receiver_email"], CFG["receiver_password"]))
    for pair in CFG["extra_emails"].split(","):
        pair = pair.strip()
        if ":" in pair:
            e, p = pair.split(":", 1)
            if e and p:
                accounts.append((e.strip(), p.strip()))
    return accounts

# ═══════════════════════════════════════════════════════════════════════════
#  IN-MEMORY STORES & CACHING
# ═══════════════════════════════════════════════════════════════════════════

VERIFIED_UTRS:  dict[str, dict]   = {}
RATE_STORE:     dict[str, list]   = {}
REFRESH_TOKENS: dict[str, dict]   = {}
AUDIT_LOG:      list[dict]        = []
EMAIL_CACHE:    dict[str, dict]   = {}
CACHE_LOCK = Lock()

MAX_AUDIT = 500

# ═══════════════════════════════════════════════════════════════════════════
#  SECURITY HEADERS
# ═══════════════════════════════════════════════════════════════════════════

SECURITY_HEADERS = {
    "X-Content-Type-Options":    "nosniff",
    "X-Frame-Options":           "DENY",
    "X-XSS-Protection":          "1; mode=block",
    "Referrer-Policy":           "strict-origin-when-cross-origin",
    "Permissions-Policy":        "geolocation=(), microphone=(), camera=()",
    "Content-Security-Policy":   (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'"
    ),
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Cross-Origin-Opener-Policy":"same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

@app.after_request
def apply_headers(resp: Response) -> Response:
    for k, v in SECURITY_HEADERS.items():
        resp.headers[k] = v
    origin = request.headers.get("Origin", "")
    allowed = CFG["allowed_origins"]
    if "*" in allowed or origin in allowed:
        resp.headers["Access-Control-Allow-Origin"]  = origin or "*"
    resp.headers["Access-Control-Allow-Methods"]     = "GET,POST,OPTIONS"
    resp.headers["Access-Control-Allow-Headers"]     = "Content-Type,Authorization,X-Api-Key"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Access-Control-Max-Age"]           = "3600"
    resp.headers["Server"]                           = "UPIVerifier/7.1-Fast"
    return resp

@app.before_request
def cors_preflight():
    if request.method == "OPTIONS":
        return apply_headers(app.make_default_options_response())

# ═══════════════════════════════════════════════════════════════════════════
#  AUDIT LOGGING & RATE LIMITING
# ═══════════════════════════════════════════════════════════════════════════

def _audit(event: str, data: dict | None = None):
    entry = {
        "id":    str(uuid.uuid4())[:8],
        "ts":    datetime.datetime.utcnow().isoformat() + "Z",
        "event": event,
        "ip":    _client_ip(),
        "data":  data or {},
    }
    AUDIT_LOG.append(entry)
    if len(AUDIT_LOG) > MAX_AUDIT:
        AUDIT_LOG.pop(0)

def _client_ip() -> str:
    for h in ("X-Forwarded-For", "CF-Connecting-IP", "X-Real-IP"):
        v = request.headers.get(h)
        if v:
            return v.split(",")[0].strip()
    return request.remote_addr or "unknown"

def _check_rate(ip: str, max_req: int, window: int = 900) -> tuple[bool, int]:
    now = time.time()
    hits = RATE_STORE.get(ip, [])
    hits = [t for t in hits if now - t < window]
    remaining = max(0, max_req - len(hits))
    if len(hits) >= max_req:
        RATE_STORE[ip] = hits
        return False, 0
    hits.append(now)
    RATE_STORE[ip] = hits
    return True, remaining - 1

def rate_limit(max_req: int | None = None, window: int = 900):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            ip = _client_ip()
            if ip in CFG["ip_blacklist"]:
                _audit("IP_BLOCKED", {"ip": ip})
                return jsonify({"status": "error", "message": "Access denied."}), 403
            if ip in CFG["ip_whitelist"]:
                return fn(*args, **kwargs)
            limit = max_req or CFG["rate_max"]
            allowed, remaining = _check_rate(ip, limit, window)
            if not allowed:
                _audit("RATE_LIMITED", {"ip": ip, "limit": limit})
                resp = jsonify({"status": "error", "message": "Too many requests."})
                resp.headers["Retry-After"] = str(window)
                return resp, 429
            resp = fn(*args, **kwargs)
            if isinstance(resp, tuple):
                r, code = resp
            else:
                r, code = resp, 200
            if hasattr(r, "headers"):
                r.headers["X-RateLimit-Limit"]     = str(limit)
                r.headers["X-RateLimit-Remaining"] = str(remaining)
            return (r, code) if isinstance(resp, tuple) else r
        return wrapper
    return decorator

# ═══════════════════════════════════════════════════════════════════════════
#  INPUT SANITIZATION
# ═══════════════════════════════════════════════════════════════════════════

@lru_cache(maxsize=512)
def _sanitize(val: str) -> str:
    val = html_mod.escape(val)
    val = re.sub(r'[<>"\';\\]', '', val)
    val = re.sub(r'[\x00-\x1f\x7f]', '', val)
    val = re.sub(r'\s+', ' ', val).strip()
    return val[:512]

@lru_cache(maxsize=256)
def _sanitize_amount(val: str) -> str:
    return re.sub(r'[^0-9.]', '', val)[:12]

# ═══════════════════════════════════════════════════════════════════════════
#  JWT AUTHENTICATION
# ═══════════════════════════════════════════════════════════════════════════

def _make_jwt(payload: dict, expiry_seconds: int = 900) -> str:
    if not HAS_JWT:
        return base64.b64encode(json.dumps({**payload, "exp": time.time() + expiry_seconds}).encode()).decode()
    payload = {**payload, "exp": time.time() + expiry_seconds, "iat": time.time(), "jti": str(uuid.uuid4())}
    return _jwt.encode(payload, CFG["jwt_secret"], algorithm="HS256")

def _decode_jwt(token: str) -> dict | None:
    try:
        if not HAS_JWT:
            return json.loads(base64.b64decode(token + "==").decode())
        return _jwt.decode(token, CFG["jwt_secret"], algorithms=["HS256"])
    except Exception:
        return None

def require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else request.headers.get("X-Api-Key", "")
        if not token:
            return jsonify({"status": "error", "message": "Admin auth required."}), 401
        payload = _decode_jwt(token)
        if not payload or payload.get("role") != "admin":
            return jsonify({"status": "error", "message": "Admin access required."}), 403
        g.user = payload
        return fn(*args, **kwargs)
    return wrapper

# ═══════════════════════════════════════════════════════════════════════════
#  NOTIFICATIONS
# ═══════════════════════════════════════════════════════════════════════════

def _telegram(msg: str):
    if not HAS_REQUESTS or not CFG["tg_token"] or not CFG["tg_chat"]:
        return
    try:
        _requests.post(
            f"https://api.telegram.org/bot{CFG['tg_token']}/sendMessage",
            json={"chat_id": CFG["tg_chat"], "text": msg, "parse_mode": "HTML"},
            timeout=3,
        )
    except Exception:
        pass

def _fire_webhook(event: str, data: dict):
    if not HAS_REQUESTS or not CFG["webhook_url"]:
        return
    payload = {"event": event, "ts": datetime.datetime.utcnow().isoformat() + "Z", **data}
    try:
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        sig = f"sha256={hmac.new(CFG['webhook_secret'].encode(), body.encode(), hashlib.sha256).hexdigest()}"
        _requests.post(
            CFG["webhook_url"],
            data=body,
            headers={"X-Signature-SHA256": sig, "Content-Type": "application/json"},
            timeout=3,
        )
    except Exception:
        pass

# ═══════════════════════════════════════════════════════════════════════════
#  ⚡ UTR & AMOUNT MATCHING ENGINE
# ═══════════════════════════════════════════════════════════════════════════

_UTR_PATTERNS_RAW = [
    (r'\b(\d{12})\b', 95),
    (r'\b(FMPIB[A-Z0-9]{4,20})\b', 98),
    (r'\b(FMP[A-Z0-9]{6,20})\b', 95),
    (r'UTR\s*(?:No\.?|Number|#|ID)?\s*[:\-]?\s*([A-Z0-9]{10,22})', 92),
    (r'UPI\s*Ref(?:erence)?\s*(?:No\.?)?\s*[:\-]?\s*([A-Z0-9]{10,22})', 90),
    (r'Ref(?:erence)?\s*(?:No\.?|ID|Number)?\s*[:\-]?\s*([A-Z0-9]{10,22})', 80),
    (r'RRN\s*[:\-]?\s*(\d{12})', 93),
    (r'\b(PPBL\d{12,18})\b', 90),
    (r'\b(GPAY[A-Z0-9]{6,16})\b', 88),
    (r'\b(YBL[A-Z0-9]{6,16})\b', 88),
    (r'\b(ICIC[A-Z0-9]{6,16})\b', 88),
    (r'\b(HDFC[A-Z0-9]{6,16})\b', 88),
    (r'\b(SBIN[A-Z0-9]{6,16})\b', 88),
    (r'\b([A-Z]{4}\d{8,16})\b', 60),
]
_UTR_PATTERNS_COMPILED = [(re.compile(pat, re.IGNORECASE), conf) for pat, conf in _UTR_PATTERNS_RAW]

def _norm_utr(s: str) -> str:
    return re.sub(r'[^A-Z0-9]', '', s.upper())

@lru_cache(maxsize=1024)
def _extract_utrs(text: str) -> tuple:
    seen: dict[str, int] = {}
    for pat, base_conf in _UTR_PATTERNS_COMPILED:
        for m in pat.finditer(text):
            raw = m.group(1) if m.lastindex else m.group(0)
            val = _norm_utr(raw)
            if len(val) >= 8:
                seen[val] = max(seen.get(val, 0), base_conf)
    return tuple(sorted([{"value": v, "confidence": c} for v, c in seen.items()], key=lambda x: -x["confidence"]))

@lru_cache(maxsize=256)
def _amount_variants(amt: str) -> tuple:
    try:
        f = float(amt)
        n = int(f)
    except ValueError:
        return ()
    return tuple([
        f"₹{n}", f"₹ {n}", f"₹{f:.2f}", f"rs.{n}", f"rs. {n}", f"rs {n}",
        f"inr {n}", f"inr{n}", f" {n}.00", f"amount {n}", f"amount: {n}",
        f"amount ₹{n}", str(n), f"{f:.2f}",
    ])

def _fuzzy_match(user_utr: str, candidates: tuple) -> dict | None:
    u = _norm_utr(user_utr)
    best_score, best_cand = 0.0, None
    for cand in candidates:
        cv = cand["value"]
        if u == cv or u in cv or cv in u:
            return {**cand, "confidence": min(100, cand["confidence"] + 5), "match_type": "exact"}
        ratio = difflib.SequenceMatcher(None, u, cv).ratio()
        if ratio > best_score:
            best_score, best_cand = ratio, cand
    if best_score >= 0.82 and best_cand:
        return {**best_cand, "confidence": int(best_cand["confidence"] * best_score), "match_type": "fuzzy"}
    return None

class _Stripper(HTMLParser):
    def __init__(self):
        super().__init__()
        self._parts = []
    def handle_data(self, d):
        self._parts.append(d)
    def result(self):
        return ' '.join(self._parts)

@lru_cache(maxsize=256)
def _html_to_text(raw: str) -> str:
    try:
        s = _Stripper()
        s.feed(raw)
        return html_mod.unescape(s.result())
    except Exception:
        return re.sub(r'<[^>]+>', ' ', raw)

def _get_body(msg) -> str:
    plain, rich = [], []
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct not in ('text/plain', 'text/html'):
                continue
            raw = part.get_payload(decode=True)
            if not raw:
                continue
            decoded = raw.decode('utf-8', errors='ignore')
            if ct == 'text/plain':
                plain.append(decoded)
            else:
                rich.append(_html_to_text(decoded))
    else:
        raw = msg.get_payload(decode=True) or b''
        decoded = raw.decode('utf-8', errors='ignore')
        if msg.get_content_type() == 'text/html':
            rich.append(_html_to_text(decoded))
        else:
            plain.append(decoded)
    return '\n'.join(plain) if plain else '\n'.join(rich)

# ═══════════════════════════════════════════════════════════════════════════
#  ⚡ PARALLEL IMAP SCANNER & CACHING
# ═══════════════════════════════════════════════════════════════════════════

def _fetch_recent_ids(mail, minutes: int) -> list[bytes]:
    since = (datetime.datetime.utcnow() - datetime.timedelta(days=1)).strftime('%d-%b-%Y')
    query = f'(OR OR OR OR OR FROM "fampay" TEXT "upi" TEXT "credited" TEXT "payment" TEXT "received" SINCE {since})'
    try:
        ok, data = mail.search(None, query)
        if ok != 'OK' or not data[0]:
            return []
        all_ids = data[0].split()
    except Exception:
        return []

    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)
    id_list = b','.join(all_ids[-CFG["max_emails"]:])
    if not id_list:
        return []

    dated = []
    try:
        _, batch = mail.fetch(id_list, '(RFC822.HEADER)')
        for item in batch:
            if isinstance(item, tuple):
                h = email.message_from_bytes(item[1])
                dt_tuple = email.utils.parsedate_tz(h.get('Date', ''))
                if dt_tuple:
                    ts = datetime.datetime.fromtimestamp(email.utils.mktime_tz(dt_tuple), tz=datetime.timezone.utc)
                    if ts >= cutoff:
                        dated.append((item[0].split()[0], ts))
    except Exception:
        return []

    dated.sort(key=lambda x: x[1], reverse=True)
    return [eid for eid, _ in dated[:CFG["max_emails"]]]

def _scan_single_account(email_addr: str, password: str, amount_keys: tuple, user_utr: str, minutes: int) -> dict | None:
    with CACHE_LOCK:
        cached = EMAIL_CACHE.get(email_addr)
        if cached and (time.time() - cached["ts"]) < CFG["cache_ttl"]:
            emails = cached["emails"]
        else:
            emails = []
            try:
                conn = imaplib.IMAP4_SSL("imap.gmail.com", timeout=10)
                conn.login(email_addr, password.replace(' ', ''))
                conn.select('inbox')
                ids = _fetch_recent_ids(conn, minutes)
                if ids:
                    _, mdata = conn.fetch(b','.join(ids), '(RFC822)')
                    for item in mdata:
                        if isinstance(item, tuple):
                            try:
                                msg = email.message_from_bytes(item[1])
                                emails.append({"body": _get_body(msg)})
                            except Exception:
                                pass
                conn.logout()
                EMAIL_CACHE[email_addr] = {"ts": time.time(), "emails": emails}
            except Exception as e:
                logger.error(f"IMAP error {email_addr}: {e}")
                return None

    for em in emails:
        body_lower = em["body"].lower()
        if not any(k in body_lower for k in amount_keys):
            continue
        candidates = _extract_utrs(em["body"])
        if not candidates:
            continue
        matched = _fuzzy_match(user_utr, candidates)
        if matched:
            return {**matched, "account": email_addr}
    return None

def verify_payment(amount_str: str, user_utr: str) -> dict:
    amount_keys = _amount_variants(amount_str)
    if not amount_keys:
        return {"status": "error", "message": "Invalid amount.", "utr": None, "confidence": 0}

    accounts = _get_accounts()
    if not accounts:
        return {"status": "error", "message": "No email configured in environment.", "utr": None, "confidence": 0}

    norm_user = _norm_utr(user_utr)
    if norm_user in VERIFIED_UTRS:
        return {"status": "error", "message": "This UTR already verified (anti double-spend).", "utr": norm_user, "confidence": 100}

    with ThreadPoolExecutor(max_workers=min(len(accounts), CFG["max_workers"])) as executor:
        futures = {
            executor.submit(_scan_single_account, acc, pwd, amount_keys, user_utr, CFG["scan_min"]): acc
            for acc, pwd in accounts
        }
        for future in as_completed(futures):
            res = future.result()
            if res:
                utr = res["value"]
                VERIFIED_UTRS[utr] = {"amount": amount_str, "ts": datetime.datetime.utcnow().isoformat() + "Z", "account": res["account"]}
                _telegram(f"<b>✅ Payment Verified</b>\nAmount: ₹{amount_str}\nUTR: <code>{utr}</code>")
                _fire_webhook("payment.verified", {"amount": amount_str, "utr": utr, "confidence": res["confidence"]})
                return {
                    "status": "success",
                    "message": "✅ Payment Verified Successfully!",
                    "utr": utr,
                    "confidence": res["confidence"],
                    "account": res["account"]
                }

    return {"status": "error", "message": "Payment not found across configured accounts.", "utr": None, "confidence": 0}

# ═══════════════════════════════════════════════════════════════════════════
#  ROUTES & API ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════

@app.route('/')
def home():
    return render_template_string(_HTML_UI)

@app.route('/api/healthz')
def healthz():
    return jsonify({
        "status": "ok",
        "version": "7.1.0-ultrafast",
        "accounts": len(_get_accounts()),
        "verified_utrs": len(VERIFIED_UTRS),
        "ts": datetime.datetime.utcnow().isoformat() + "Z"
    })

@app.route('/api/verify', methods=['GET', 'POST'])
@rate_limit(max_req=60)
def api_verify():
    if request.method == 'GET':
        txn_id = _sanitize(request.args.get('txn_id', ''))
        amount = _sanitize_amount(request.args.get('amount', ''))
    else:
        body = request.get_json(force=True, silent=True) or {}
        txn_id = _sanitize(str(body.get('txn_id', '')))
        amount = _sanitize_amount(str(body.get('amount', '')))

    if not txn_id or not amount:
        return jsonify({"status": "error", "message": "txn_id and amount required."}), 400

    start = time.time()
    result = verify_payment(amount, txn_id)
    result["response_time_ms"] = round((time.time() - start) * 1000, 1)

    code = 200 if result["status"] == "success" else 400
    return jsonify(result), code

@app.route('/api/auth/login', methods=['POST'])
@rate_limit(max_req=10)
def auth_login():
    data = request.get_json(force=True, silent=True) or {}
    pw = str(data.get('password', ''))
    if pw != CFG["admin_pw_hash"] and hashlib.sha256(pw.encode()).hexdigest() != CFG["admin_pw_hash"]:
        return jsonify({"status": "error", "message": "Invalid password."}), 401

    token = _make_jwt({"user": "admin", "role": "admin"}, 900)
    return jsonify({"status": "success", "access_token": token})

@app.route('/api/admin/stats')
@require_admin
def admin_stats():
    return jsonify({
        "status": "ok",
        "verified_utrs": len(VERIFIED_UTRS),
        "cache_entries": len(EMAIL_CACHE),
        "accounts": len(_get_accounts())
    })

# ═══════════════════════════════════════════════════════════════════════════
#  WEB UI DASHBOARD
# ═══════════════════════════════════════════════════════════════════════════

_HTML_UI = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>⚡ UPI & FamPay Verifier v7.1</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',system-ui,sans-serif;background:#060d1a;color:#e2e8f0;
     min-height:100vh;display:flex;flex-direction:column;align-items:center;padding:1.5rem}
.card{background:#0f1929;border:1px solid #1a2744;border-radius:1.5rem;
      padding:2.2rem 2rem;width:100%;max-width:460px;box-shadow:0 30px 80px #000a;margin:auto}
h2{text-align:center;font-size:1.4rem;font-weight:800;color:#f1f5f9;margin-bottom:5px}
.sub{text-align:center;font-size:12px;color:#4a6080;margin-bottom:1.6rem}
.field{margin-bottom:1rem}
label{display:block;font-size:11px;color:#4a6080;font-weight:700;
      letter-spacing:.06em;text-transform:uppercase;margin-bottom:5px}
input{width:100%;padding:12px 14px;border-radius:9px;border:1.5px solid #1a2744;
      background:#060d1a;color:#f1f5f9;font-size:14px;outline:none}
input:focus{border-color:#4f46e5;box-shadow:0 0 0 3px #4f46e520}
button{width:100%;padding:13px;border-radius:9px;border:none;
       background:linear-gradient(135deg,#4338ca,#7c3aed);color:#fff;
       font-weight:700;font-size:15px;cursor:pointer;margin-top:.5rem}
button:hover{opacity:.9}
#st{display:none;margin-top:1.2rem;padding:14px;border-radius:10px;font-size:13px;line-height:1.7}
.ok{background:#0a2010;border:1.5px solid #1a4020;color:#4ade80}
.err{background:#1a0808;border:1.5px solid #3a1010;color:#f87171}
.ld{background:#0a1020;border:1.5px solid #1a2740;color:#60a5fa}
.timing{font-size:10px;opacity:.7;margin-top:6px;color:#f0abfc}
</style>
</head>
<body>
<div class="card">
  <h2>⚡ UPI / FamPay Verifier</h2>
  <p class="sub">Ultra-Fast Edition v7.1</p>
  <div class="field">
    <label>Transaction / UTR ID</label>
    <input id="txn" type="text" placeholder="e.g. 412345678901">
  </div>
  <div class="field">
    <label>Amount (₹)</label>
    <input id="amt" type="number" placeholder="e.g. 99">
  </div>
  <button id="btn" onclick="go()">Verify Payment</button>
  <div id="st"></div>
</div>
<script>
async function go(){
  const txn = document.getElementById('txn').value.trim();
  const amt = document.getElementById('amt').value.trim();
  const btn = document.getElementById('btn');
  const st = document.getElementById('st');
  if(!txn || !amt) return;
  btn.disabled = true;
  btn.textContent = 'Scanning...';
  st.className = 'ld'; st.style.display = 'block'; st.innerHTML = '⚡ Scanning accounts in parallel...';
  try {
    const r = await fetch(`/api/verify?txn_id=${encodeURIComponent(txn)}&amount=${encodeURIComponent(amt)}`);
    const d = await r.json();
    if(d.status === 'success'){
      st.className = 'ok';
      st.innerHTML = `✅ ${d.message}<br>UTR: <b>${d.utr}</b><div class="timing">Speed: ${d.response_time_ms}ms</div>`;
    } else {
      st.className = 'err';
      st.innerHTML = '❌ ' + (d.message || 'Not found');
    }
  } catch(e){
    st.className = 'err'; st.innerHTML = '❌ Network error';
  } finally {
    btn.disabled = false; btn.textContent = 'Verify Payment';
  }
}
</script>
</body>
</html>"""

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 8000))
    app.run(host='0.0.0.0', port=port, debug=False)
