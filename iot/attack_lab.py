#!/usr/bin/env python3
"""Attack Simulation Laboratory for Zero Trust IoT Demonstration."""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "iot"))
sys.path.insert(0, str(ROOT / "security"))
import sensor_simulator as sim


def make_payload(device_id, temp_c, humidity_pct, battery_pct):
    return {
        "device_id": device_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "temperature_c": round(float(temp_c), 2),
        "humidity_percent": round(float(humidity_pct), 2),
        "battery_percent": round(float(battery_pct), 2),
    }


def run_normal(device_id):
    print(f"[LAB] Sending NORMAL authenticated telemetry for {device_id}...", flush=True)
    sim.send_reading(make_payload(device_id, 4.1, 54.5, 92.0))


def run_thermal_spike(device_id):
    print(f"[LAB] Launching THERMAL SPIKE attack on {device_id} (42.5 C)...", flush=True)
    sim.send_reading(make_payload(device_id, 42.5, 88.0, 91.0))


def run_ai_drift(device_id):
    print(f"[LAB] Launching STEALTH AI DRIFT attack on {device_id}...", flush=True)
    baseline = [(4.0, 55.0), (4.1, 55.2), (3.9, 54.8), (4.0, 55.1), (4.2, 55.3), (4.0, 55.0)]
    for idx, (t, h) in enumerate(baseline, 1):
        print(f"  -> Baseline sample {idx}/6: {t} C, {h}% humidity", flush=True)
        sim.send_reading(make_payload(device_id, t, h, 90.0))
        time.sleep(0.5)
    print("  -> Injecting stealth spoofed reading: 9.5 C with frozen humidity (55.0%)...", flush=True)
    sim.send_reading(make_payload(device_id, 9.5, 55.0, 90.0))


def run_tampered_hmac(device_id):
    print(f"[LAB] Launching TAMPERED HMAC SIGNATURE attack as {device_id}...", flush=True)
    opener = sim.URL_OPENERS.get(device_id)
    if opener is None:
        print(f"Error: {device_id} not configured in sensor_simulator.URL_OPENERS", flush=True)
        return

    body = json.dumps(make_payload(device_id, 4.0, 55.0, 90.0), separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        sim.RECEIVER_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Device-Challenge": "forged-challenge-nonce-001",
            "X-Device-Signature": "0" * 64,
        },
        method="POST",
    )
    try:
        with opener.open(req, timeout=3) as resp:
            print(f"Unexpected HTTP {resp.status}: {resp.read().decode()}", flush=True)
    except urllib.error.HTTPError as err:
        print(f"[DEFENSE CONFIRMED] Receiver rejected tampered HMAC -> HTTP {err.code}: {err.read().decode(errors='replace')}", flush=True)
    except Exception as err:
        print(f"[CONNECTION ERROR] {err}", flush=True)


def run_replay(device_id):
    print(f"[LAB] Launching REPLAY ATTACK simulation as {device_id}...", flush=True)
    opener = sim.URL_OPENERS.get(device_id)
    if opener is None:
        print(f"Error: {device_id} not configured in sensor_simulator.URL_OPENERS", flush=True)
        return

    base_url = sim.RECEIVER_URL.rsplit("/", 1)[0]
    challenge_url = f"{base_url}/challenge?device_id={device_id}"
    try:
        with opener.open(challenge_url, timeout=3) as resp:
            challenge_data = json.loads(resp.read().decode("utf-8"))
        challenge = challenge_data.get("challenge", "replay-nonce")
    except Exception as err:
        print(f"[LAB] Could not fetch live challenge ({err}); using synthetic replay nonce.", flush=True)
        challenge = "synthetic-replay-nonce"

    body = json.dumps(make_payload(device_id, 4.2, 55.0, 90.0), separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Device-Challenge": challenge,
        "X-Device-Signature": "a" * 64,
    }
    for attempt in (1, 2):
        req = urllib.request.Request(sim.RECEIVER_URL, data=body, headers=headers, method="POST")
        try:
            with opener.open(req, timeout=3) as resp:
                print(f"Attempt {attempt} -> HTTP {resp.status}", flush=True)
        except urllib.error.HTTPError as err:
            print(f"Attempt {attempt} [REJECTED] -> HTTP {err.code}: {err.read().decode(errors='replace')}", flush=True)
        except Exception as err:
            print(f"Attempt {attempt} [ERROR] -> {err}", flush=True)


def main():
    parser = argparse.ArgumentParser(description="Zero Trust IoT Attack Simulation Laboratory")
    parser.add_argument(
        "--scenario",
        required=True,
        choices=["normal", "thermal-spike", "ai-drift", "replay", "tampered-hmac"],
        help="Attack or baseline scenario to simulate",
    )
    parser.add_argument(
        "--device",
        default="quarantine-test-01",
        help="Target device ID (default: quarantine-test-01)",
    )
    args = parser.parse_args()

    dispatch = {
        "normal": run_normal,
        "thermal-spike": run_thermal_spike,
        "ai-drift": run_ai_drift,
        "replay": run_replay,
        "tampered-hmac": run_tampered_hmac,
    }
    dispatch[args.scenario](args.device)


if __name__ == "__main__":
    main()
