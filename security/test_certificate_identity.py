import unittest

from security.certificate_identity import (
    certificate_matches_device,
    device_id_from_peer_certificate,
)


REGISTERED = {
    "iot-test-01": {},
    "iot-sensor-001": {},
}


class CertificateIdentityTests(unittest.TestCase):
    def test_matching_registered_identity(self):
        cert = {
            "subjectAltName": [
                ("URI", "urn:iot:device:iot-test-01")
            ]
        }
        self.assertEqual(
            device_id_from_peer_certificate(cert, REGISTERED),
            "iot-test-01",
        )
        self.assertTrue(
            certificate_matches_device(cert, "iot-test-01", REGISTERED)
        )

    def test_certificate_cannot_claim_another_device(self):
        cert = {
            "subjectAltName": [
                ("URI", "urn:iot:device:iot-test-01")
            ]
        }
        self.assertFalse(
            certificate_matches_device(cert, "iot-sensor-001", REGISTERED)
        )

    def test_unregistered_identity_rejected(self):
        cert = {
            "subjectAltName": [
                ("URI", "urn:iot:device:unknown-device")
            ]
        }
        self.assertIsNone(
            device_id_from_peer_certificate(cert, REGISTERED)
        )

    def test_missing_uri_san_rejected(self):
        self.assertIsNone(
            device_id_from_peer_certificate(
                {"subjectAltName": []}, REGISTERED
            )
        )

    def test_duplicate_uri_sans_rejected(self):
        cert = {
            "subjectAltName": [
                ("URI", "urn:iot:device:iot-test-01"),
                ("URI", "urn:iot:device:iot-sensor-001"),
            ]
        }
        self.assertIsNone(
            device_id_from_peer_certificate(cert, REGISTERED)
        )

    def test_wrong_uri_prefix_rejected(self):
        cert = {
            "subjectAltName": [
                ("URI", "https://example.invalid/iot-test-01")
            ]
        }
        self.assertIsNone(
            device_id_from_peer_certificate(cert, REGISTERED)
        )

    def test_empty_identity_rejected(self):
        cert = {
            "subjectAltName": [("URI", "urn:iot:device:")]
        }
        self.assertIsNone(
            device_id_from_peer_certificate(cert, REGISTERED)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
