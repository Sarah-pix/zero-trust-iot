
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from device_auth_service import DeviceAuthService


class DeviceAuthServiceTests(unittest.TestCase):
    def setUp(self):
        self.service = DeviceAuthService()
        self.device_id = "iot-test-01"
        self.payload = {
            "device_id": self.device_id,
            "timestamp": "2026-10-11T10:00:00Z",
            "temperature_c": 25.0,
            "humidity_percent": 50.0,
            "battery_percent": 90.0,
        }

    def test_registered_device_can_authenticate(self):
        challenge = self.service.issue_challenge(self.device_id)
        response = self.service.sign_for_local_test(
            self.device_id, challenge, self.payload
        )
        self.assertTrue(
            self.service.verify_telemetry(
                self.device_id, challenge, response, self.payload
            )
        )

    def test_unknown_device_cannot_get_challenge(self):
        self.assertIsNone(self.service.issue_challenge("unknown-device"))

    def test_modified_payload_is_rejected(self):
        challenge = self.service.issue_challenge(self.device_id)
        response = self.service.sign_for_local_test(
            self.device_id, challenge, self.payload
        )
        modified = {**self.payload, "temperature_c": 99.0}
        self.assertFalse(
            self.service.verify_telemetry(
                self.device_id, challenge, response, modified
            )
        )

    def test_challenge_cannot_be_replayed(self):
        challenge = self.service.issue_challenge(self.device_id)
        response = self.service.sign_for_local_test(
            self.device_id, challenge, self.payload
        )
        self.assertTrue(
            self.service.verify_telemetry(
                self.device_id, challenge, response, self.payload
            )
        )
        self.assertFalse(
            self.service.verify_telemetry(
                self.device_id, challenge, response, self.payload
            )
        )

    def test_device_without_key_cannot_get_challenge(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch("device_auth_service.SECRETS_DIR", Path(temp_dir)):
                service = DeviceAuthService()
                self.assertIsNone(
                    service.issue_challenge("quarantine-test-01")
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
