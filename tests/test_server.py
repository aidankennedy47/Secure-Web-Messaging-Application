import unittest
import base64
import json
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Hash import SHA256

from server.server import sign_payload, verify_signature, is_seen, b64url
from authentication.utils import validate_key_size
from server import server

class TestSecurity(unittest.TestCase):
    def setUp(self):
        self.key = RSA.generate(4096)
        self.pub = self.key.publickey()
        # Inject the key into the module so sign_payload() can use it
        server._server_key = self.key

    def test_validate_key_size_accepts_strong_keys(self):
        pem = self.pub.export_key()
        b64 = base64.urlsafe_b64encode(pem).decode()
        self.assertTrue(validate_key_size(b64, 4096))

    def test_validate_key_size_rejects_weak_keys(self):
        weak_key = RSA.generate(1024)
        b64 = base64.urlsafe_b64encode(weak_key.publickey().export_key()).decode()
        self.assertFalse(validate_key_size(b64, 4096))

    def test_sign_and_verify_roundtrip(self):
        payload = {"user_id": "alice", "msg": "hi"}
        sig = sign_payload(payload)
        pub_b64 = b64url(self.pub.export_key())
        self.assertTrue(verify_signature(payload, sig, pub_b64))

    def test_signature_fails_on_tamper(self):
        payload = {"user_id": "alice", "msg": "hi"}
        sig = sign_payload(payload)
        payload["msg"] = "bye"
        pub_b64 = b64url(self.pub.export_key())
        self.assertFalse(verify_signature(payload, sig, pub_b64))

    def test_loop_suppression_detects_duplicate(self):
        from_id = "srv-123"
        ts = 111
        self.assertFalse(is_seen("TEST_MSG", from_id, ts))
        self.assertTrue(is_seen("TEST_MSG", from_id, ts))

if __name__ == "__main__":
    unittest.main()
