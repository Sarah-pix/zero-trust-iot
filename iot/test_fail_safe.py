
import json
import sys
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
IOT_DIR = PROJECT_ROOT / "iot"
SECURITY_DIR = PROJECT_ROOT / "security"

for directory in (IOT_DIR, SECURITY_DIR):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from telemetry_receiver import TelemetryHandler
from device_auth_service import DeviceAuthService
from device_identity import sign_challenge


class FailSafeTelemetryTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(
            ("127.0.0.1", 0),
            TelemetryHandler,
        )
        cls.port = cls.server.server_address[1]

        cls.server_thread = threading.Thread(
            target=cls.server.serve_forever,
            daemon=True,
        )
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join(timeout=3)

    def make_reading(self):
        return {
            "device_id": "iot-test-01",
            "timestamp": "2026-10-11T10:00:00Z",
            "temperature_c": 25.0,
            "humidity_percent": 50.0,
            "battery_percent": 90.0,
        }

    def post_telemetry(self, authenticate=True, missing_fields=False):
        if missing_fields:
            reading = {"device_id": "iot-test-01"}
        else:
            reading = self.make_reading()

        headers = {"Content-Type": "application/json"}

        if authenticate and not missing_fields:
            challenge_url = (
                f"http://127.0.0.1:{self.port}"
                "/challenge?device_id=iot-test-01"
            )

            with urlopen(challenge_url, timeout=3) as response:
                challenge_data = json.loads(
                    response.read().decode("utf-8")
                )

            challenge = challenge_data["challenge"]
            service = DeviceAuthService()
            key = service._load_key("iot-test-01")

            if key is None:
                raise RuntimeError(
                    "Missing test key: secrets/iot-test-01.key"
                )

            signature = sign_challenge(
                "iot-test-01",
                challenge,
                key,
                payload=reading,
            )

            headers["X-Device-Challenge"] = challenge
            headers["X-Device-Signature"] = signature

        request = Request(
            f"http://127.0.0.1:{self.port}/telemetry",
            data=json.dumps(reading).encode("utf-8"),
            headers=headers,
            method="POST",
        )

        try:
            with urlopen(request, timeout=3) as response:
                body = response.read().decode("utf-8")
                return response.status, json.loads(body)

        except HTTPError as error:
            try:
                return error.code, error.read().decode("utf-8")
            finally:
                error.close()

    @patch("telemetry_receiver.evaluate_security", return_value=None)
    def test_monitor_failure_is_explicit(self, mock_evaluate):
        status, result = self.post_telemetry()

        self.assertEqual(status, 200)
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(result["assessment_status"], "unavailable")
        self.assertIsNone(result["security_assessment"])
        mock_evaluate.assert_called_once()

    @patch(
        "telemetry_receiver.evaluate_security",
        return_value={
            "risk_score": 0,
            "risk_level": "LOW",
            "action": "ACCEPT",
        },
    )
    def test_valid_assessment_is_reported_complete(self, mock_evaluate):
        status, result = self.post_telemetry()

        self.assertEqual(status, 200)
        self.assertEqual(result["assessment_status"], "complete")
        self.assertEqual(
            result["security_assessment"]["risk_level"],
            "LOW",
        )
        mock_evaluate.assert_called_once()

    def test_missing_telemetry_fields_are_rejected(self):
        status, _ = self.post_telemetry(
            authenticate=False,
            missing_fields=True,
        )

        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
