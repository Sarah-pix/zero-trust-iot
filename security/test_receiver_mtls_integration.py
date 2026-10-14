import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from iot import telemetry_receiver
from iot.telemetry_receiver import TelemetryHandler
from security.device_identity import sign_challenge


class ReceiverMTLSIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="iot-mtls-test-")
        cls.lab = Path(cls.temp.name)

        def openssl(*args):
            result = subprocess.run(
                ["openssl", *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            if result.returncode:
                raise RuntimeError(
                    f"OpenSSL command failed: {args[0]}\\n{result.stderr}"
                )


        # Temporary self-signed test CA with explicit CA extensions.
        ca_ext = cls.lab / "ca.ext"
        ca_ext.write_text(
            "basicConstraints=critical,CA:TRUE\\n"
            "keyUsage=critical,keyCertSign,cRLSign\\n"
            "subjectKeyIdentifier=hash\\n"
        )
        openssl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(cls.lab / "ca.key"),
            "-out", str(cls.lab / "ca.crt"),
            "-subj", "/CN=IoT Integration Test CA",
            "-days", "1", "-sha256",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
        )

        def make_cert(name, san, ca=True):
            key = cls.lab / f"{name}.key"
            csr = cls.lab / f"{name}.csr"
            cert = cls.lab / f"{name}.crt"
            ext = cls.lab / f"{name}.ext"

            openssl(
                "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(csr),
                "-subj", f"/CN={name}",
            )
            ext.write_text(
                "basicConstraints=CA:FALSE\n"
                "keyUsage=digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=clientAuth,serverAuth\n"
                f"subjectAltName={san}\n"
            )
            if ca:
                openssl(
                    "x509", "-req", "-in", str(csr),
                    "-CA", str(cls.lab / "ca.crt"),
                    "-CAkey", str(cls.lab / "ca.key"),
                    "-CAcreateserial", "-out", str(cert),
                    "-days", "1", "-sha256",
                    "-extfile", str(ext),
                )
            else:
                # A separate, untrusted CA signs this client.
                openssl(
                    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(cls.lab / "other-ca.key"),
                    "-out", str(cls.lab / "other-ca.crt"),
                    "-subj", "/CN=Untrusted Test CA",
                    "-days", "1",
                )
                openssl(
                    "x509", "-req", "-in", str(csr),
                    "-CA", str(cls.lab / "other-ca.crt"),
                    "-CAkey", str(cls.lab / "other-ca.key"),
                    "-CAcreateserial", "-out", str(cert),
                    "-days", "1", "-sha256",
                    "-extfile", str(ext),
                )
            return cert, key

        cls.server_cert, cls.server_key = make_cert(
            "server", "DNS:localhost,IP:127.0.0.1"
        )
        cls.sensor_cert, cls.sensor_key = make_cert(
            "sensor", "URI:urn:iot:device:iot-test-01"
        )
        cls.untrusted_cert, cls.untrusted_key = make_cert(
            "untrusted", "URI:urn:iot:device:iot-test-01", ca=False
        )

        cls.old_mtls = os.environ.get("MTLS_REQUIRED")
        os.environ["MTLS_REQUIRED"] = "true"

        # Keep this integration test independent of the live security monitor.
        cls.old_evaluate = telemetry_receiver.evaluate_security
        telemetry_receiver.evaluate_security = lambda reading: {
            "risk_score": 0,
            "risk_level": "LOW",
            "action": "ACCEPT",
        }

        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.minimum_version = ssl.TLSVersion.TLSv1_2
        server_context.load_cert_chain(
            str(cls.server_cert), str(cls.server_key)
        )
        server_context.load_verify_locations(cafile=str(cls.lab / "ca.crt"))
        server_context.verify_mode = ssl.CERT_REQUIRED

        cls.server = HTTPServer(("127.0.0.1", 0), TelemetryHandler)
        cls.server.socket = server_context.wrap_socket(
            cls.server.socket, server_side=True
        )
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True
        )
        cls.thread.start()
        cls.base = f"https://localhost:{cls.server.server_port}"

        cls.sensor_context = ssl.create_default_context(
            cafile=str(cls.lab / "ca.crt")
        )
        cls.sensor_context.load_cert_chain(
            str(cls.sensor_cert), str(cls.sensor_key)
        )

        cls.untrusted_context = ssl.create_default_context(
            cafile=str(cls.lab / "other-ca.crt")
        )
        cls.untrusted_context.load_cert_chain(
            str(cls.untrusted_cert), str(cls.untrusted_key)
        )

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)
        telemetry_receiver.evaluate_security = cls.old_evaluate
        if cls.old_mtls is None:
            os.environ.pop("MTLS_REQUIRED", None)
        else:
            os.environ["MTLS_REQUIRED"] = cls.old_mtls
        cls.temp.cleanup()

    @classmethod
    def request(cls, path, context, payload=None, headers=None):
        data = None if payload is None else json.dumps(payload).encode()
        request = Request(
            cls.base + path,
            data=data,
            headers=headers or {},
            method="GET" if data is None else "POST",
        )
        try:
            with urlopen(request, context=context, timeout=3) as response:
                response.read()
                return response.status, None
        except HTTPError as exc:
            try:
                exc.read()
                return exc.code, None
            finally:
                exc.close()

    @classmethod
    def challenge(cls, device_id):
        path = "/challenge?" + urlencode({"device_id": device_id})
        with urlopen(
            cls.base + path, context=cls.sensor_context, timeout=3
        ) as response:
            return json.loads(response.read().decode())["challenge"]

    @staticmethod
    def reading(device_id="iot-test-01"):
        return {
            "device_id": device_id,
            "timestamp": "2026-10-13T00:00:00Z",
            "temperature_c": 25.0,
            "humidity_percent": 50.0,
            "battery_percent": 90.0,
        }

    def test_matching_certificate_can_request_challenge(self):
        self.assertTrue(self.challenge("iot-test-01"))

    def test_certificate_cannot_request_another_devices_challenge(self):
        status, _ = self.request(
            "/challenge?" + urlencode({"device_id": "iot-sensor-001"}),
            self.sensor_context,
        )
        self.assertEqual(status, 403)

    def test_certificate_cannot_submit_another_devices_telemetry(self):
        status, _ = self.request(
            "/telemetry",
            self.sensor_context,
            self.reading("iot-sensor-001"),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)

    def test_unsigned_telemetry_is_rejected(self):
        status, _ = self.request(
            "/telemetry",
            self.sensor_context,
            self.reading(),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 401)

    def test_valid_certificate_and_hmac_are_accepted(self):
        payload = self.reading()
        challenge = self.challenge("iot-test-01")
        key = telemetry_receiver.AUTH_SERVICE._load_key("iot-test-01")
        self.assertIsNotNone(key)
        signature = sign_challenge(
            "iot-test-01", challenge, key, payload=payload
        )
        status, _ = self.request(
            "/telemetry",
            self.sensor_context,
            payload,
            {
                "Content-Type": "application/json",
                "X-Device-Challenge": challenge,
                "X-Device-Signature": signature,
            },
        )
        self.assertEqual(status, 200)

    def test_untrusted_client_certificate_is_rejected(self):
        with self.assertRaises((URLError, ssl.SSLError, OSError)):
            self.request("/", self.untrusted_context)


if __name__ == "__main__":
    unittest.main(verbosity=2)
