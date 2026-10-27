import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))
import monitor


class CatalystForwardingTests(unittest.TestCase):
    def setUp(self):
        self.url = patch.object(monitor, "CATALYST_URL", "")
        self.token = patch.object(monitor, "CATALYST_TOKEN", "")
        self.url.start()
        self.token.start()
        self.addCleanup(self.url.stop)
        self.addCleanup(self.token.stop)

    def test_missing_url_disables_forwarding(self):
        result = monitor.forward_to_catalyst({
            "device_id": "sensor-01",
            "risk_score": 10,
            "risk_level": "LOW",
        })
        self.assertEqual(
            result,
            {"forwarded": False, "reason": "catalyst_not_configured"},
        )

    def test_missing_token_disables_forwarding(self):
        monitor.CATALYST_URL = "http://localhost:3000"
        result = monitor.forward_to_catalyst({
            "device_id": "sensor-01",
            "risk_score": 10,
            "risk_level": "LOW",
        })
        self.assertEqual(
            result,
            {"forwarded": False, "reason": "token_not_configured"},
        )

    @patch("monitor.urllib.request.urlopen")
    def test_network_failure_is_handled(self, mock_urlopen):
        monitor.CATALYST_URL = "http://localhost:3000"
        monitor.CATALYST_TOKEN = "test-only-token"
        mock_urlopen.side_effect = OSError("simulated network failure")

        result = monitor.forward_to_catalyst({
            "device_id": "sensor-01",
            "risk_score": 75,
            "risk_level": "HIGH",
        })

        self.assertEqual(
            result,
            {"forwarded": False, "reason": "receiver_unavailable"},
        )

    @patch("monitor.urllib.request.urlopen")
    def test_request_uses_bearer_authentication(self, mock_urlopen):
        monitor.CATALYST_URL = "http://localhost:3000/"
        monitor.CATALYST_TOKEN = "test-only-token"
        mock_urlopen.side_effect = OSError("stop before network access")

        monitor.forward_to_catalyst({
            "device_id": "sensor-01",
            "risk_score": 75,
            "risk_level": "HIGH",
        })

        request = mock_urlopen.call_args.args[0]
        self.assertEqual(
            request.full_url,
            "http://localhost:3000/telemetry",
        )
        self.assertEqual(
            request.get_header("Authorization"),
            "Bearer test-only-token",
        )
        payload = json.loads(request.data.decode("utf-8"))
        self.assertEqual(payload["device_id"], "sensor-01")
        self.assertEqual(payload["risk_score"], 75)
        self.assertEqual(payload["risk_level"], "HIGH")


if __name__ == "__main__":
    unittest.main()
