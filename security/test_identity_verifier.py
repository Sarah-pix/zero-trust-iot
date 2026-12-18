import hmac, hashlib, time, unittest
from security.identity_verifier import DynamicIdentityVerifier

class IdentityVerifierTests(unittest.TestCase):
    def setUp(self):
        self.secret = b"test-secret"
        self.body = b'{"temp":22.5}'
        self.sig = hmac.new(self.secret, self.body, hashlib.sha256).hexdigest()
        self.verifier = DynamicIdentityVerifier({"iot-sensor-001": self.secret}, max_skew_seconds=30)

    def test_valid_packet_is_verified(self):
        res = self.verifier.verify("iot-sensor-001", self.body, self.sig, time.time(), "n-1", mtls_cn="iot-sensor-001")
        self.assertTrue(res["verified"])
        self.assertEqual(res["status"], "VERIFIED")

    def test_duplicate_nonce_is_replay_detected(self):
        ts = time.time()
        self.verifier.verify("iot-sensor-001", self.body, self.sig, ts, "n-dup")
        res = self.verifier.verify("iot-sensor-001", self.body, self.sig, ts, "n-dup")
        self.assertFalse(res["verified"])
        self.assertEqual(res["status"], "REPLAY_DETECTED")

    def test_expired_timestamp_is_rejected(self):
        res = self.verifier.verify("iot-sensor-001", self.body, self.sig, time.time() - 120, "n-exp")
        self.assertFalse(res["verified"])
        self.assertEqual(res["status"], "EXPIRED")

    def test_invalid_hmac_is_rejected(self):
        res = self.verifier.verify("iot-sensor-001", self.body, "bad-sig", time.time(), "n-bad")
        self.assertFalse(res["verified"])
        self.assertEqual(res["status"], "INVALID_SIG")

    def test_mtls_cn_mismatch_is_spoofed(self):
        res = self.verifier.verify("iot-sensor-001", self.body, self.sig, time.time(), "n-cn", mtls_cn="other-device")
        self.assertFalse(res["verified"])
        self.assertEqual(res["status"], "SPOOFED")

if __name__ == "__main__":
    unittest.main()
