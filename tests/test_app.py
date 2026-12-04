import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import app as verifier
import storage


class MatchingTests(unittest.TestCase):
    def test_utr_requires_full_exact_normalized_value(self):
        candidates = ({"value": "412345678901", "confidence": 95},)
        self.assertIsNotNone(verifier._fuzzy_match("4123-4567-8901", candidates))
        self.assertIsNone(verifier._fuzzy_match("45678901", candidates))
        self.assertIsNone(verifier._fuzzy_match("----", candidates))
        self.assertIsNone(verifier._fuzzy_match("412345678902", candidates))

    def test_amount_matching_does_not_accept_substrings_or_truncated_decimals(self):
        one = verifier._amount_variants("1")
        self.assertTrue(any(p.search("Amount: ₹1.00") for p in one))
        self.assertFalse(any(p.search("Amount: ₹100.00") for p in one))
        self.assertFalse(any(p.search("UTR 123456789999; payment amount ₹100") for p in one))

        decimal = verifier._amount_variants("99.99")
        self.assertTrue(any(p.search("INR 99.99 credited") for p in decimal))
        self.assertFalse(any(p.search("Amount: ₹99.00") for p in decimal))
        self.assertFalse(any(p.search("Amount: ₹1999.99") for p in decimal))

        half = verifier._amount_variants("99.50")
        self.assertTrue(any(p.search("Amount: ₹99.50") for p in half))
        self.assertTrue(any(p.search("Amount: ₹99.5") for p in half))
        self.assertFalse(any(p.search("Amount: ₹99.00") for p in half))
        thousand = verifier._amount_variants("1000.00")
        self.assertTrue(any(p.search("Amount: ₹1,000.00") for p in thousand))

    def test_amount_validation(self):
        self.assertEqual(verifier._parse_amount("99.50"), verifier.Decimal("99.50"))
        self.assertEqual(verifier._parse_amount("1,000.00"), verifier.Decimal("1000.00"))
        for value in ("0", "-1", "NaN", "Infinity", "1.001", "1e3", "12..3", "12,34"):
            with self.subTest(value=value):
                self.assertIsNone(verifier._parse_amount(value))


class RequestSecurityTests(unittest.TestCase):
    def setUp(self):
        self.client = verifier.app.test_client()

    def test_invalid_transaction_ids_are_rejected_before_scanning(self):
        for txn_id in ("----", "1234", "<script>"):
            with self.subTest(txn_id=txn_id):
                response = self.client.post(
                    "/api/verify",
                    json={"txn_id": txn_id, "amount": "99"},
                )
                self.assertEqual(response.status_code, 400)

    def test_verification_endpoint_is_post_only(self):
        response = self.client.get("/api/verify?txn_id=412345678901&amount=99")
        self.assertEqual(response.status_code, 405)

    def test_malformed_json_shape_is_rejected(self):
        response = self.client.post("/api/verify", json=["not", "an", "object"])
        self.assertEqual(response.status_code, 400)

    def test_unconfigured_admin_login_fails_closed(self):
        with patch.dict(verifier.CFG, {"admin_pw_hash": "", "jwt_secret": ""}):
            response = self.client.post("/api/auth/login", json={"password": "anything"})
        self.assertEqual(response.status_code, 503)

    def test_admin_login_rejects_non_object_json(self):
        response = self.client.post("/api/auth/login", json=["not", "an", "object"])
        self.assertEqual(response.status_code, 400)

    def test_configured_bcrypt_and_jwt_admin_auth(self):
        import bcrypt

        password_hash = bcrypt.hashpw(b"test-password", bcrypt.gensalt()).decode()
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(verifier.CFG, {
                "admin_pw_hash": password_hash,
                "jwt_secret": "test-signing-secret-that-is-long-enough",
            }), patch.dict(os.environ, {"DATABASE_PATH": os.path.join(temp_dir, "admin.sqlite3")}):
                login = self.client.post("/api/auth/login", json={"password": "test-password"})
                self.assertEqual(login.status_code, 200)
                token = login.get_json()["access_token"]
                stats = self.client.get("/api/admin/stats", headers={"Authorization": f"Bearer {token}"})
                self.assertEqual(stats.status_code, 200)

    def test_forwarded_ip_headers_are_not_trusted(self):
        with verifier.app.test_request_context(
            "/", headers={"X-Forwarded-For": "127.0.0.1"},
            environ_base={"REMOTE_ADDR": "192.0.2.17"},
        ):
            self.assertEqual(verifier._client_ip(), "192.0.2.17")

    def test_wildcard_cors_never_enables_credentials(self):
        with patch.dict(verifier.CFG, {"allowed_origins": ["*"]}):
            response = self.client.get("/", headers={"Origin": "https://attacker.example"})
        self.assertEqual(response.headers.get("Access-Control-Allow-Origin"), "*")
        self.assertNotIn("Access-Control-Allow-Credentials", response.headers)

    def test_allowlisted_origin_does_not_enable_cookie_credentials(self):
        with patch.dict(verifier.CFG, {"allowed_origins": ["https://shop.example"]}):
            response = self.client.get("/", headers={"Origin": "https://shop.example"})
        self.assertEqual(response.headers.get("Access-Control-Allow-Origin"), "https://shop.example")
        self.assertNotIn("Access-Control-Allow-Credentials", response.headers)

    def test_rate_limit_updates_are_atomic_for_same_ip(self):
        verifier.RATE_STORE.clear()
        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(lambda _: verifier._check_rate("198.51.100.2", 5), range(50)))
        self.assertEqual(sum(allowed for allowed, _ in results), 5)


class ImapAndStorageTests(unittest.TestCase):
    def test_imap_search_uses_valid_date_only_expression(self):
        class FakeMail:
            query = None

            def search(self, _charset, query):
                self.query = query
                return "OK", [b""]

        mail = FakeMail()
        self.assertEqual(verifier._fetch_recent_ids(mail, 15), [])
        self.assertRegex(mail.query, r"^\(SINCE \d{2}-[A-Za-z]{3}-\d{4}\)$")
        self.assertNotIn("OR OR", mail.query)

    def test_account_scans_overlap_during_imap_network_wait(self):
        barrier = threading.Barrier(2)
        state_lock = threading.Lock()
        state = {"active": 0, "max_active": 0}

        class FakeIMAP:
            def __init__(self, *_args, **_kwargs):
                pass

            def login(self, *_args):
                with state_lock:
                    state["active"] += 1
                    state["max_active"] = max(state["max_active"], state["active"])
                barrier.wait(timeout=5)

            def select(self, *_args):
                return "OK", [b"INBOX"]

            def search(self, _charset, _query):
                return "OK", [b""]

            def logout(self):
                with state_lock:
                    state["active"] -= 1
                return "BYE", [b"logged out"]

        verifier.EMAIL_CACHE.clear()
        with patch.object(verifier.imaplib, "IMAP4_SSL", side_effect=lambda *a, **k: FakeIMAP()):
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(
                    lambda addr: verifier._scan_single_account(addr, "fake", (), "412345678901", 15),
                    ("one@example.test", "two@example.test"),
                ))
        self.assertEqual(results, [None, None])
        self.assertEqual(state["max_active"], 2)

    def test_duplicate_claim_is_atomic(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = os.path.join(temp_dir, "verified.sqlite3")
            with patch.dict(os.environ, {"DATABASE_PATH": db_path}):
                barrier = threading.Barrier(12)

                def claim():
                    barrier.wait(timeout=5)
                    return storage.claim_verified("412345678901", "99.00")

                with ThreadPoolExecutor(max_workers=12) as pool:
                    claims = list(pool.map(lambda _: claim(), range(12)))
                self.assertEqual(sum(claims), 1)
                self.assertTrue(storage.is_verified("412345678901"))
                self.assertEqual(storage.verified_count(), 1)


if __name__ == "__main__":
    unittest.main()
