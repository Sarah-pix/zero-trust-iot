import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

HOST = "0.0.0.0"
PORT = 8082

def assess_telemetry(data):
    score = 0
    reasons = []

    temperature = data.get("temperature_c")
    humidity = data.get("humidity_percent")
    battery = data.get("battery_percent")

    if not isinstance(temperature, (int, float)):
        score += 40
        reasons.append("invalid_temperature")
    elif temperature < -20 or temperature > 80:
        score += 40
        reasons.append("temperature_out_of_range")

    if not isinstance(humidity, (int, float)):
        score += 30
        reasons.append("invalid_humidity")
    elif humidity < 0 or humidity > 100:
        score += 30
        reasons.append("humidity_out_of_range")

    if not isinstance(battery, (int, float)):
        score += 20
        reasons.append("invalid_battery")
    elif battery < 0 or battery > 100:
        score += 20
        reasons.append("battery_out_of_range")
    elif battery < 15:
        score += 10
        reasons.append("low_battery")

    level = "HIGH" if score >= 40 else "MEDIUM" if score >= 20 else "LOW"

    return {
        "risk_score": min(score, 100),
        "risk_level": level,
        "reasons": reasons,
        "action": "ALERT" if score >= 20 else "ACCEPT",
    }

class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, body):
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {"status": "healthy"})
        else:
            self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        if self.path != "/evaluate":
            self.send_json(404, {"error": "not_found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 16384:
                self.send_json(400, {"error": "invalid_content_length"})
                return

            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                self.send_json(400, {"error": "JSON_object_required"})
                return

            result = assess_telemetry(data)
            event = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "device_id": data.get("device_id", "unknown"),
                **result,
            }
            print(json.dumps(event), flush=True)
            self.send_json(200, event)

        except (ValueError, json.JSONDecodeError):
            self.send_json(400, {"error": "invalid_json"})

    def log_message(self, fmt, *args):
        print(f"{self.client_address[0]} - {fmt % args}", flush=True)

if __name__ == "__main__":
    print(f"Security monitor listening on {HOST}:{PORT}", flush=True)
    HTTPServer((HOST, PORT), Handler).serve_forever()
