import os
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch, sentinel

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "iot"))
sys.path.insert(0, str(ROOT / "security"))

import sensor_simulator


DEVICE_ID = "iot-sensor-001"
CERT_VAR = "RECEIVER_CLIENT_CERT_IOT_SENSOR_001"
KEY_VAR = "RECEIVER_CLIENT_KEY_IOT_SENSOR_001"


class SimulatorMTLSTests(unittest.TestCase):
    def test_default_mode_builds_standard_opener(self):
        with patch.object(sensor_simulator, "RECEIVER_MTLS", False):
            with patch.object(
                sensor_simulator.urllib.request,
                "build_opener",
                return_value=sentinel.opener,
            ) as build_opener:
                result = sensor_simulator.build_url_opener(DEVICE_ID)

        self.assertIs(result, sentinel.opener)
        build_opener.assert_called_once_with()

    def test_mtls_requires_device_id(self):
        with patch.object(sensor_simulator, "RECEIVER_MTLS", True):
            with self.assertRaisesRegex(RuntimeError, "requires a device_id"):
                sensor_simulator.build_url_opener()

    def test_mtls_without_device_certificate_paths_fails_closed(self):
        with patch.object(sensor_simulator, "RECEIVER_MTLS", True):
            with patch.dict(
                os.environ,
                {
                    "RECEIVER_CA_FILE": "",
                    CERT_VAR: "",
                    KEY_VAR: "",
                },
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "mTLS requires RECEIVER_CA_FILE"
                ):
                    sensor_simulator.build_url_opener(DEVICE_ID)

    def test_mtls_builds_tls_opener_with_device_certificate(self):
        context = Mock()

        with patch.object(sensor_simulator, "RECEIVER_MTLS", True):
            with patch.dict(
                os.environ,
                {
                    "RECEIVER_CA_FILE": "/tmp/test-ca.pem",
                    CERT_VAR: "/tmp/test-client.pem",
                    KEY_VAR: "/tmp/test-client-key.pem",
                },
            ):
                with patch.object(
                    sensor_simulator.ssl,
                    "create_default_context",
                    return_value=context,
                ) as create_context:
                    with patch.object(
                        sensor_simulator.urllib.request,
                        "HTTPSHandler",
                        return_value=sentinel.https_handler,
                    ) as https_handler:
                        with patch.object(
                            sensor_simulator.urllib.request,
                            "build_opener",
                            return_value=sentinel.opener,
                        ) as build_opener:
                            result = sensor_simulator.build_url_opener(DEVICE_ID)

        create_context.assert_called_once_with(cafile="/tmp/test-ca.pem")
        self.assertEqual(
            context.minimum_version,
            sensor_simulator.ssl.TLSVersion.TLSv1_2,
        )
        context.load_cert_chain.assert_called_once_with(
            certfile="/tmp/test-client.pem",
            keyfile="/tmp/test-client-key.pem",
        )
        https_handler.assert_called_once_with(context=context)
        build_opener.assert_called_once_with(sentinel.https_handler)
        self.assertIs(result, sentinel.opener)


if __name__ == "__main__":
    unittest.main()
