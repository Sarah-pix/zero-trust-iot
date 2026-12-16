
import hmac
import json
import logging
import math
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "0.0.0.0"
PORT = 8082
MAX_BODY_BYTES = 16384
EVENT_TIMEOUT_SECONDS = 2

EVENT_RECEIVER_URL = os.environ.get(
    "EVENT_RECEIVER_URL",
    "http://127.0.0.1:8083/event",
)
EVENT_TOKEN = os.environ.get("EVENT_TOKEN", "")
# Optional Catalyst cloud reporting; disabled unless configured.
CATALYST_URL = os.environ.get("CATALYST_URL", "").rstrip("/")
CATALYST_TOKEN = os.environ.get("CATALYST_TOKEN", "")
CATALYST_TIMEOUT_SECONDS = 2
# Only this explicitly registered test device can enter the
# quarantine dry-run workflow during this prototype.
EVENT_FORWARD_DEVICE = "quarantine-test-01"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)


def forward_to_catalyst(event):
    """Optionally report a completed assessment to Catalyst."""
    if not CATALYST_URL:
        return {"forwarded": False, "reason": "catalyst_not_configured"}

    if not CATALYST_TOKEN:
        return {"forwarded": False, "reason": "token_not_configured"}

    payload = {
        "device_id": event.get("device_id"),
        "risk_score": event.get("risk_score"),
        "risk_level": event.get("risk_level"),
    }

    request = urllib.request.Request(
        f"{CATALYST_URL.rstrip('/')}/telemetry",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {CATALYST_TOKEN}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(
            request, timeout=CATALYST_TIMEOUT_SECONDS
        ) as response:
            body = response.read(4097)
            if len(body) > 4096:
                return {"forwarded": False, "reason": "response_too_large"}

            result = json.loads(body)
            if response.status != 200 or result.get("status") != "accepted":
                return {"forwarded": False, "reason": "receiver_rejected"}

            return {"forwarded": True, "receiver_status": response.status}

    except urllib.error.HTTPError as exc:
        logging.warning("catalyst_http_error status=%s", exc.code)
        return {"forwarded": False, "reason": "receiver_http_error"}
    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError,
        json.JSONDecodeError,
    ):
        logging.warning("catalyst_forwarding_failed")
        return {"forwarded": False, "reason": "receiver_unavailable"}

from collections import deque


class DeviceAnomalyDetector:
    """Lightweight online behavioral & statistical anomaly detector per IoT device."""

    def __init__(self, window_size=30):
        self.window_size = window_size
        self.history = {}  # device_id -> deque of (temp, humidity, battery)

    def reset(self, device_id=None):
        if device_id is None:
            self.history.clear()
        else:
            self.history.pop(device_id, None)

    def evaluate(self, device_id, temp, humidity, battery):
        if not isinstance(device_id, str) or not device_id.strip():
            return 0, [], {"anomaly_score": 0.0, "samples": 0}

        buf = self.history.setdefault(device_id, deque(maxlen=self.window_size))
        extra_score = 0
        reasons = []
        z_temp = 0.0

        if len(buf) >= 5:
            temps = [x[0] for x in buf]
            mean_t = sum(temps) / len(temps)
            var_t = sum((x - mean_t) ** 2 for x in temps) / len(temps)
            std_t = math.sqrt(var_t)
            if std_t > 0.05:
                z_temp = abs(temp - mean_t) / std_t
                if z_temp > 2.8:
                    extra_score += 25
                    reasons.append(f"ai_temperature_zscore_anomaly(z={z_temp:.2f})")

        if len(buf) >= 1:
            prev_t, prev_h, _ = buf[-1]
            delta_t = abs(temp - prev_t)
            delta_h = abs(humidity - prev_h)

            if delta_t >= 4.0:
                extra_score += 25
                reasons.append(f"ai_rapid_temperature_shift(dt={delta_t:.1f}C)")

            if delta_t >= 3.0 and delta_h == 0.0:
                extra_score += 20
                reasons.append("ai_spoofed_sensor_correlation")

        # Only learn from non-extreme readings so attacks don't poison the baseline
        if extra_score == 0 and -20 <= temp <= 30 and 0 <= humidity <= 100:
            buf.append((temp, humidity, battery))

        anomaly_score = round(min(1.0, (extra_score / 50.0) + (z_temp / 10.0)), 3)
        return extra_score, reasons, {
            "anomaly_score": anomaly_score,
            "z_score_temp": round(z_temp, 2),
            "baseline_samples": len(buf),
        }


ANOMALY_DETECTOR = DeviceAnomalyDetector()


def assess_telemetry(data):
    score = 0
    reasons = []

    temperature = data.get("temperature_c")
    humidity = data.get("humidity_percent")
    battery = data.get("battery_percent")

    # Reject booleans, NaN and infinity as invalid numeric readings.
    if (
        isinstance(temperature, bool)
        or not isinstance(temperature, (int, float))
        or not math.isfinite(temperature)
    ):
        score += 40
        reasons.append("invalid_temperature")
    elif temperature < -20 or temperature > 30:
        score += 40
        reasons.append("temperature_out_of_range")

    if (
        isinstance(humidity, bool)
        or not isinstance(humidity, (int, float))
        or not math.isfinite(humidity)
    ):
        score += 30
        reasons.append("invalid_humidity")
    elif humidity < 0 or humidity > 100:
        score += 30
        reasons.append("humidity_out_of_range")

    if (
        isinstance(battery, bool)
        or not isinstance(battery, (int, float))
        or not math.isfinite(battery)
    ):
        score += 20
        reasons.append("invalid_battery")
    elif battery < 0 or battery > 100:
        score += 20
        reasons.append("battery_out_of_range")
    elif battery < 15:
        score += 10
        reasons.append("low_battery")

    ai_details = {"anomaly_score": 0.0, "z_score_temp": 0.0, "baseline_samples": 0}
    if (
        not isinstance(temperature, bool)
        and isinstance(temperature, (int, float))
        and math.isfinite(temperature)
        and not isinstance(humidity, bool)
        and isinstance(humidity, (int, float))
        and math.isfinite(humidity)
        and not isinstance(battery, bool)
        and isinstance(battery, (int, float))
        and math.isfinite(battery)
    ):
        ai_score, ai_reasons, ai_details = ANOMALY_DETECTOR.evaluate(
            data.get("device_id"), temperature, humidity, battery
        )
        score += ai_score
        reasons.extend(ai_reasons)

    level = (
        "HIGH" if score >= 40
        else "MEDIUM" if score >= 20
        else "LOW"
    )

    return {
        "risk_score": min(score, 100),
        "risk_level": level,
        "reasons": reasons,
        "action": "ALERT" if score >= 20 else "ACCEPT",
        "ai_anomaly": ai_details,
    }


def forward_event(event):
    """Forward only the designated test device's assessment."""
    if event.get("device_id") != EVENT_FORWARD_DEVICE:
        return {"forwarded": False, "reason": "device_not_selected"}

    if not EVENT_TOKEN:
        logging.warning("event_forwarding_skipped reason=token_not_configured")
        return {"forwarded": False, "reason": "token_not_configured"}

    payload = {
        "device_id": event["device_id"],
        "risk_level": event["risk_level"],
        "action": event["action"],
    }

    request = urllib.request.Request(
        EVENT_RECEIVER_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-Event-Token": EVENT_TOKEN,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(
            request, timeout=EVENT_TIMEOUT_SECONDS
        ) as response:
            body = response.read(MAX_BODY_BYTES + 1)
            if len(body) > MAX_BODY_BYTES:
                raise ValueError("event_receiver_response_too_large")

            result = json.loads(body)
            if response.status != 200:
                logging.warning(
                    "event_forwarding_rejected status=%s", response.status
                )
                return {"forwarded": False, "reason": "receiver_rejected"}

            logging.info(
                "event_forwarded device_id=%s decision=%s dry_run=%s",
                event["device_id"],
                result.get("decision", "unknown"),
                result.get("dry_run", "unknown"),
            )
            return {
                "forwarded": True,
                "receiver_status": response.status,
                "decision": result.get("decision"),
                "dry_run": result.get("dry_run"),
            }

    except urllib.error.HTTPError as exc:
        # Never log request headers or authentication tokens.
        try:
            error_body = json.loads(exc.read(2048))
            error_code = (
                error_body.get("error", "unknown")
                if isinstance(error_body, dict)
                else "unknown"
            )
            if not isinstance(error_code, str):
                error_code = "unknown"
            error_code = "".join(
                char for char in error_code
                if char.isalnum() or char in "_-"
            )[:64] or "unknown"
        except (ValueError, json.JSONDecodeError):
            error_code = "unparseable_response"
        except OSError:
            error_code = "response_read_failed"
        logging.warning(
            "event_forwarding_http_error status=%s reason=%s",
            exc.code,
            error_code,
        )
        return {
            "forwarded": False,
            "reason": "receiver_http_error",
        }
    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError,
        json.JSONDecodeError,
    ):
        logging.warning("event_forwarding_failed", exc_info=True)
        return {"forwarded": False, "reason": "receiver_unavailable"}


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, body):
        payload = json.dumps(body, allow_nan=False).encode("utf-8")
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
            if length <= 0 or length > MAX_BODY_BYTES:
                self.send_json(400, {"error": "invalid_content_length"})
                return

            raw_body = self.rfile.read(length)
            if len(raw_body) != length:
                self.send_json(400, {"error": "incomplete_request_body"})
                return

            data = json.loads(raw_body)
            if not isinstance(data, dict):
                self.send_json(400, {"error": "JSON_object_required"})
                return

            device_id = data.get("device_id")
            if not isinstance(device_id, str) or not device_id.strip():
                self.send_json(400, {"error": "invalid_device_id"})
                return

            assessment = assess_telemetry(data)
            event = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "device_id": device_id,
                **assessment,
            }

            # Reporting failures must not interrupt local security assessment.
            event["event_delivery"] = forward_event(event)
            event["catalyst_delivery"] = forward_to_catalyst(event)

            logging.info("security_assessment %s", json.dumps(event))
            self.send_json(200, event)

        except (ValueError, json.JSONDecodeError):
            self.send_json(400, {"error": "invalid_json"})
        except (BrokenPipeError, ConnectionResetError):
            logging.warning("client_disconnected_during_response")

    def log_message(self, fmt, *args):
        logging.info("%s - %s", self.client_address[0], fmt % args)


if __name__ == "__main__":
    logging.info("Security monitor listening on %s:%s", HOST, PORT)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
