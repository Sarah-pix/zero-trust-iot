import json
import os
import random
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from device_identity import sign_challenge

RECEIVER_BASE_URL = os.environ.get(
    "RECEIVER_BASE_URL",
    "http://telemetry-receiver.seg-app.svc.cluster.local:8080",
)
RECEIVER_URL = f"{RECEIVER_BASE_URL.rstrip('/')}/telemetry"
CHALLENGE_URL = f"{RECEIVER_BASE_URL.rstrip('/')}/challenge"
RECEIVER_MTLS = os.environ.get("RECEIVER_MTLS", "false").lower() == "true"


def build_url_opener(device_id=None):
    if not RECEIVER_MTLS:
        return urllib.request.build_opener()

    if not device_id:
        raise RuntimeError("mTLS opener requires a device_id")

    suffix = "".join(
        ch if ch.isalnum() else "_" for ch in device_id
    ).upper()

    ca_file = os.environ.get("RECEIVER_CA_FILE")
    cert_var = f"RECEIVER_CLIENT_CERT_{suffix}"
    key_var = f"RECEIVER_CLIENT_KEY_{suffix}"
    client_cert = os.environ.get(cert_var)
    client_key = os.environ.get(key_var)

    if not all((ca_file, client_cert, client_key)):
        raise RuntimeError(
            f"mTLS requires RECEIVER_CA_FILE, {cert_var}, and {key_var}"
        )

    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=client_cert, keyfile=client_key)

    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context)
    )


# Keep the device list aligned with the device registry.
DEVICES = [
    {
        "device_id": "iot-sensor-001",
        "temperature_range": (20.0, 35.0),
        "humidity_range": (30.0, 80.0),
        "battery_range": (50, 100),
    },
    {
        "device_id": "quarantine-test-01",
        "temperature_range": (20.0, 35.0),
        "humidity_range": (30.0, 80.0),
        "battery_range": (50, 100),
    },
]


URL_OPENERS = {
    device["device_id"]: build_url_opener(device["device_id"])
    for device in DEVICES
}


def generate_reading(device):
    return {
        "device_id": device["device_id"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "temperature_c": round(
            random.uniform(*device["temperature_range"]), 2
        ),
        "humidity_percent": round(
            random.uniform(*device["humidity_range"]), 2
        ),
        "battery_percent": random.randint(*device["battery_range"]),
    }


def get_device_key(device_id):
    """Load a device-specific hexadecimal HMAC key from a mounted secret."""
    secrets_dir = os.environ.get("DEVICE_SECRETS_DIR", "/run/device-secrets")
    key_path = os.path.join(secrets_dir, f"{device_id}.key")

    try:
        with open(key_path, "r", encoding="utf-8") as key_file:
            key = bytes.fromhex(key_file.read().strip())
    except (OSError, ValueError) as error:
        raise RuntimeError(
            f"No valid key is available for device {device_id}"
        ) from error

    if len(key) < 32:
        raise RuntimeError(
            f"Device key for {device_id} must contain at least 32 bytes"
        )

    return key


def get_challenge(device_id):
    query = urllib.parse.urlencode({"device_id": device_id})
    request = urllib.request.Request(
        f"{CHALLENGE_URL}?{query}",
        headers={"Accept": "application/json"},
        method="GET",
    )

    with URL_OPENERS[device_id].open(request, timeout=3) as response:
        result = json.loads(response.read().decode("utf-8"))

    challenge = result.get("challenge")
    if not isinstance(challenge, str) or not challenge:
        raise RuntimeError("Receiver returned an invalid challenge")

    if result.get("device_id") != device_id:
        raise RuntimeError("Receiver challenge device ID mismatch")

    return challenge


def send_reading(reading):
    device_id = reading["device_id"]

    try:
        # Sign the exact JSON object that will be sent.
        key = get_device_key(device_id)
        challenge = get_challenge(device_id)
        signature = sign_challenge(
            device_id,
            challenge,
            key,
            payload=reading,
        )

        payload = json.dumps(
            reading,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")

        request = urllib.request.Request(
            RECEIVER_URL,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-Device-Challenge": challenge,
                "X-Device-Signature": signature,
            },
            method="POST",
        )

        with URL_OPENERS[device_id].open(request, timeout=3) as response:
            result = json.loads(response.read().decode("utf-8"))
            print(
                json.dumps({
                    "event": "telemetry_sent",
                    "device_id": device_id,
                    "http_stats": response.status,
                    "response": result,
                }),
                flush=True,
            )

    except urllib.error.HTTPError as error:
        try:
            error_body = error.read().decode("utf-8", errors="replace")
        finally:
            error.close()

        print(
            json.dumps({
                "event": "telemetry_send_failed",
                "device_id": device_id,
                "http_status": error.code,
                "error": error_body,
            }),
            flush=True,
        )

    except (
        OSError,
        ValueError,
        TypeError,
        RuntimeError,
        urllib.error.URLError,
    ) as error:
        print(
            json.dumps({
                "event": "telemetry_send_failed",
                "device_id": device_id,
                "error": str(error),
            }),
            flush=True,
        )


if __name__ == "__main__":
    print(f"Sending authenticated readings to {RECEIVER_URL}", flush=True)

    try:
        while True:
            for device in DEVICES:
                send_reading(generate_reading(device))
            time.sleep(5)

    except KeyboardInterrupt:
        print("\nSensor simulator stopped.", flush=True)
