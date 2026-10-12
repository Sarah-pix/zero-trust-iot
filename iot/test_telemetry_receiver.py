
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


class TelemetryReceiverTests(unittest.TestCase):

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

    def get_challenge(self, device_id="iot-test-01"):
        url = (
            f"http://127.0.0.1:{self.port}"
            f"/challenge?device_id={device_id}"
        )

        with urlopen(url, timeout=3) as response:
            data = json.loads(response.read().decode("utf-8"))

        return data["challenge"]

    def send_reading(
        self,
        include_auth=True,
        modify_after_signing=False,
    ):
        reading = self.make_reading()
        headers = {"Content-Type": "application/json"}

        if include_auth:
            challenge = self.get_challenge()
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

            if modify_after_signing:
                reading["temperature_c"] = 99.0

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
                return (
                    response.status,
                    response.read().decode("utf-8"),
                )
        except HTTPError as error:
            try:
                return (
                    error.code,
                    error.read().decode("utf-8"),
                )
            finally:
                error.close()

    @patch("telemetry_receiver.evaluate_security")
    def test_monitor_available_reports_complete(self, mock_evaluate):
        mock_evaluate.return_value = {
            "risk_score": 0,
            "risk_level": "LOW",
            "action": "ACCEPT",
        }

        status, body = self.send_reading()

        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(result["device_id"], "iot-test-01")
        self.assertEqual(result["assessment_status"], "complete")
        self.assertEqual(
            result["security_assessment"]["risk_level"],
            "LOW",
        )
        mock_evaluate.assert_called_once()

    @patch("telemetry_receiver.evaluate_security")
    def test_monitor_unavailable_is_not_reported_as_complete(
        self, mock_evaluate
    ):
        mock_evaluate.return_value = None

        status, body = self.send_reading()

        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(result["assessment_status"], "unavailable")
        self.assertIsNone(result["security_assessment"])
        mock_evaluate.assert_called_once()

    @patch("telemetry_receiver.evaluate_security")
    def test_unsigned_telemetry_is_rejected(self, mock_evaluate):
        status, _ = self.send_reading(include_auth=False)

        self.assertEqual(status, 401)
        mock_evaluate.assert_not_called()

    @patch("telemetry_receiver.evaluate_security")
    def test_modified_payload_is_rejected(self, mock_evaluate):
        status, _ = self.send_reading(
            include_auth=True,
            modify_after_signing=True,
        )

        self.assertEqual(status, 401)
        mock_evaluate.assert_not_called()

    def test_unknown_device_cannot_get_challenge(self):
        url = (
            f"http://127.0.0.1:{self.port}"
            "/challenge?device_id=unknown-device"
        )

        with self.assertRaises(HTTPError) as context:
            urlopen(url, timeout=3)

        error = context.exception
        try:
            self.assertEqual(error.code, 403)
        finally:
            error.close()

    @patch("telemetry_receiver.evaluate_security")
    def test_replayed_challenge_is_rejected(self, mock_evaluate):
        # Return a real JSON-serializable assessment.
        mock_evaluate.return_value = {
            "risk_score": 0,
            "risk_level": "LOW",
            "action": "ACCEPT",
        }

        reading = self.make_reading()
        challenge = self.get_challenge()

        service = DeviceAuthService()
        key = service._load_key("iot-test-01")

        if key is None:
            self.fail("Missing test key: secrets/iot-test-01.key")

        signature = sign_challenge(
            "iot-test-01",
            challenge,
            key,
            payload=reading,
        )

        request = Request(
            f"http://127.0.0.1:{self.port}/telemetry",
            data=json.dumps(reading).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-Device-Challenge": challenge,
                "X-Device-Signature": signature,
            },
            method="POST",
        )

        # First use of the challenge must succeed.
        with urlopen(request, timeout=3) as response:
            self.assertEqual(response.status, 200)
            response.read()

        # Reuse of the same challenge must return HTTP 401.
        with self.assertRaises(HTTPError) as context:
            urlopen(request, timeout=3)

        error = context.exception
        try:
            self.assertEqual(error.code, 401)
        finally:
            error.close()

        # Only the first request should reach the security monitor.
        mock_evaluate.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
