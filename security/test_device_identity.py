import unittest
from unittest.mock import patch

from device_identity import ChallengeManager, sign_challenge


class DeviceIdentityTests(unittest.TestCase):
    
    def test_payload_bound_signature_is_verified(self):
        payload = {
            "temperature_c": 25.0,
            "humidity_percent": 50.0,
        }
        challenge = self.manager.issue(self.device_id)
        response = sign_challenge(
            self.device_id,
            challenge,
            self.secret_key,
            payload=payload,
        )

        self.assertTrue(
            self.manager.verify(
                self.device_id,
                challenge,
                response,
                self.secret_key,
                payload=payload,
            )
        )

    def test_modified_payload_is_rejected(self):
        payload = {
            "temperature_c": 25.0,
            "humidity_percent": 50.0,
        }
        modified_payload = {
            "temperature_c": 99.0,
            "humidity_percent": 50.0,
        }
        challenge = self.manager.issue(self.device_id)
        response = sign_challenge(
            self.device_id,
            challenge,
            self.secret_key,
            payload=payload,
        )

        self.assertFalse(
            self.manager.verify(
                self.device_id,
                challenge,
                response,
                self.secret_key,
                payload=modified_payload,
            )
        )

    def setUp(self):
        self.device_id = "iot-test-01"
        self.secret_key = b"A" * 32
        self.manager = ChallengeManager(ttl_seconds=60)
        self.challenge = self.manager.issue(self.device_id)
        self.response = sign_challenge(
            self.device_id, self.challenge, self.secret_key
        )

    def test_valid_response_is_verified(self):
        self.assertTrue(self.manager.verify(
            self.device_id, self.challenge, self.response, self.secret_key
        ))

    def test_replayed_challenge_is_rejected(self):
        self.assertTrue(self.manager.verify(
            self.device_id, self.challenge, self.response, self.secret_key
        ))
        self.assertFalse(self.manager.verify(
            self.device_id, self.challenge, self.response, self.secret_key
        ))

    def test_tampered_response_is_rejected_and_consumes_challenge(self):
        self.assertFalse(self.manager.verify(
            self.device_id, self.challenge, "0" * 64, self.secret_key
        ))
        self.assertFalse(self.manager.verify(
            self.device_id, self.challenge, self.response, self.secret_key
        ))

    def test_wrong_secret_is_rejected(self):
        self.assertFalse(self.manager.verify(
            self.device_id, self.challenge, self.response, b"B" * 32
        ))

    def test_changed_device_id_is_rejected(self):
        self.assertFalse(self.manager.verify(
            "unknown-device", self.challenge, self.response, self.secret_key
        ))

    def test_expired_challenge_is_rejected(self):
        with patch("device_identity.time.monotonic", return_value=100.0):
            manager = ChallengeManager(ttl_seconds=1)
            challenge = manager.issue(self.device_id)
            response = sign_challenge(
                self.device_id, challenge, self.secret_key
            )

        with patch("device_identity.time.monotonic", return_value=102.0):
            self.assertFalse(manager.verify(
                self.device_id, challenge, response, self.secret_key
            ))

    def test_invalid_inputs_are_rejected(self):
        self.assertFalse(self.manager.verify(
            self.device_id, "", self.response, self.secret_key
        ))
        self.assertFalse(self.manager.verify(
            self.device_id, self.challenge, self.response, b"short"
        ))

    def test_challenges_are_fresh(self):
        self.assertNotEqual(
            self.manager.issue(self.device_id),
            self.manager.issue(self.device_id),
        )


if __name__ == "__main__":
    unittest.main()
