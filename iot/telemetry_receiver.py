
import json
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime, timezone

HOST = "0.0.0.0"
PORT = 8080

SECURITY_MONITOR_URL = (
    "http://zero-trust-security-monitor.seg-security.svc.cluster.local:8082/evaluate"
)


def evaluate_security(reading):
    """Send telemetry to the security monitor without blocking ingestion indefinitely."""
    payload = json.dumps(reading).encode("utf-8")
    request = urllib.request.Request(
        SECURITY_MONITOR_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=2) as response:
            return json.loads(response.read().decode("utf-8"))
    except Exception as exc:
        print(json.dumps({
            "event": "security_monitor_unavailable",
            "device_id": reading.get("device_id"),
            "error": str(exc),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }), flush=True)
        return None


class TelemetryHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/telemetry":
            self.send_error(404, "Use POST /telemetry")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 16384:
                self.send_error(400, "Invalid payload size")
                return

            reading = json.loads(self.rfile.read(length))
            required = {
                "device_id",
                "timestamp",
                "temperature_c",
                "humidity_percent",
                "battery_percent",
            }

            if not isinstance(reading, dict) or not required.issubset(reading):
                self.send_error(400, "Missing required telemetry fields")
                return

            received_at = datetime.now(timezone.utc).isoformat()

            print(json.dumps({
                "event": "telemetry_received",
                "received_at": received_at,
                "telemetry": reading,
            }), flush=True)

            assessment = evaluate_security(reading)

            if assessment is not None:
                print(json.dumps({
                    "event": "security_assessment",
                    "received_at": received_at,
                    "device_id": reading.get("device_id"),
                    "assessment": assessment,
                }), flush=True)

            result = {
                "status": "accepted",
                "device_id": reading["device_id"],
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
            print("Client disconnected before response completed.", flush=True)

    def log_message(self, format_string, *args):
        print(f"{self.client_address[0]} - {format_string % args}", flush=True)


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), TelemetryHandler)
    print(f"Telemetry receiver listening on {HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nReceiver stopped.")
    finally:
        server.server_close()
