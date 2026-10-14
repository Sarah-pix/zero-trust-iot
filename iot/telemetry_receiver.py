
import json
import os
import ssl
import sys
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SECURITY_DIR = PROJECT_ROOT / "security"

if str(SECURITY_DIR) not in sys.path:
    sys.path.insert(0, str(SECURITY_DIR))

from device_auth_service import DeviceAuthService
from certificate_identity import certificate_matches_device

HOST = "0.0.0.0"
PORT = 8080

SECURITY_MONITOR_URL = (
    "http://zero-trust-security-monitor."
    "seg-security.svc.cluster.local:8082/evaluate"
)

AUTH_SERVICE = DeviceAuthService()


def evaluate_security(reading):
    """Request a security assessment from the Zero Trust monitor."""
    payload = json.dumps(reading).encode("utf-8")

    request = urllib.request.Request(
        SECURITY_MONITOR_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=2) as response:
            assessment = json.loads(
                response.read().decode("utf-8")
            )

            if not isinstance(assessment, dict):
                raise ValueError(
                    "Security monitor returned an invalid assessment"
                )

            return assessment

    except Exception as exc:
        print(
            json.dumps({
                "event": "security_monitor_unavailable",
                "device_id": reading.get("device_id"),
                "error": str(exc),
                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat(),
            }),
            flush=True,
        )
        return None


class TelemetryHandler(BaseHTTPRequestHandler):
    """Authenticate and validate IoT telemetry readings."""

    def _certificate_matches(self, device_id):
        if os.environ.get("MTLS_REQUIRED", "false").lower() != "true":
            return True
        try:
            peer_cert = self.connection.getpeercert()
            return certificate_matches_device(
                peer_cert, device_id, AUTH_SERVICE.registry
            )
        except Exception:
            return False

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path != "/challenge":
            self.send_error(404, "Endpoint not found")
            return

        device_ids = parse_qs(parsed.query).get("device_id", [])

        if len(device_ids) != 1 or not device_ids[0].strip():
            self.send_error(400, "Provide one device_id")
            return

        device_id = device_ids[0]
        if not self._certificate_matches(device_id):
            self.send_error(403, "Certificate/device identity mismatch")
            return

        try:
            challenge = AUTH_SERVICE.issue_challenge(device_id)
        except Exception:
            challenge = None

        if challenge is None:
            self.send_error(
                403,
                "Device is not registered or has no key",
            )
            return

        response = json.dumps({
            "device_id": device_id,
            "challenge": challenge,
            "expires_in_seconds": 60,
        }).encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def do_POST(self):
        if self.path != "/telemetry":
            self.send_error(404, "Endpoint not found")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))

            if length <= 0 or length > 16384:
                self.send_error(400, "Invalid telemetry request size")
                return

            body = self.rfile.read(length)
            reading = json.loads(body.decode("utf-8"))

            required = {
                "device_id",
                "timestamp",
                "temperature_c",
                "humidity_percent",
                "battery_percent",
            }

            if (
                not isinstance(reading, dict)
                or not required.issubset(reading)
            ):
                self.send_error(400, "Missing required telemetry fields")
                return

            device_id = reading.get("device_id")
            if not self._certificate_matches(device_id):
                self.send_error(403, "Certificate/device identity mismatch")
                return
            challenge = self.headers.get("X-Device-Challenge")
            signature = self.headers.get("X-Device-Signature")

            if not challenge or not signature:
                self.send_error(
                    401,
                    "Device authentication required",
                )
                return

            authenticated = AUTH_SERVICE.verify_telemetry(
                device_id=device_id,
                challenge=challenge,
                response=signature,
                payload=reading,
            )

            if not authenticated:
                self.send_error(
                    401,
                    "Device authentication failed",
                )
                return

            # Only authenticated telemetry reaches this point.
            received_at = datetime.now(timezone.utc).isoformat()

            print(
                json.dumps({
                    "event": "telemetry_received",
                    "received_at": received_at,
                    "telemetry": reading,
                }),
                flush=True,
            )

            assessment = evaluate_security(reading)

            if assessment is not None:
                print(
                    json.dumps({
                        "event": "security_assessment",
                        "received_at": received_at,
                        "device_id": device_id,
                        "assessment": assessment,
                    }),
                    flush=True,
                )

            assessment_status = (
                "complete"
                if isinstance(assessment, dict)
                else "unavailable"
            )

            result = {
                "status": "accepted",
                "device_id": device_id,
                "assessment_status": assessment_status,
                "security_assessment": assessment,
            }

            response = json.dumps(result).encode("utf-8")

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        except (ValueError, json.JSONDecodeError):
            self.send_error(400, "Invalid JSON")

        except (BrokenPipeError, ConnectionResetError):
            print(
                "Client disconnected before response completed.",
                flush=True,
            )

    def log_message(self, format_string, *args):
        print(
            f"{self.client_address[0]} - "
            f"{format_string % args}",
            flush=True,
        )


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), TelemetryHandler)
    if os.environ.get("MTLS_REQUIRED", "false").lower() == "true":
        cert_file = os.environ.get("MTLS_SERVER_CERT")
        key_file = os.environ.get("MTLS_SERVER_KEY")
        ca_file = os.environ.get("MTLS_CLIENT_CA")
        if not all((cert_file, key_file, ca_file)):
            server.server_close()
            raise RuntimeError("mTLS requires server cert, key, and client CA paths")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert_file, key_file)
        context.load_verify_locations(cafile=ca_file)
        context.verify_mode = ssl.CERT_REQUIRED
        server.socket = context.wrap_socket(server.socket, server_side=True)

    print(
        f"Telemetry receiver listening on {HOST}:{PORT}",
        flush=True,
    )

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nReceiver stopped.")
    finally:
        server.server_close()
