import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from audit_logger import record_security_event

TWIN_STATE_PATH = Path(__file__).with_name("digital_twin_state.json")
MAX_THERMAL_SLEW_C_PER_MIN = 3.5


def load_twins() -> dict:
    if TWIN_STATE_PATH.exists():
        return json.loads(TWIN_STATE_PATH.read_text(encoding="utf-8"))
    return {
        "quarantine-test-01": {
            "expected_temp_c": 4.0,
            "expected_humidity_pct": 62.0,
            "last_updated_epoch": time.time() - 60,
            "drift_strikes": 0,
        }
    }


def save_twins(state: dict):
    TWIN_STATE_PATH.write_text(json.dumps(state, indent=2), encoding="utf-8")


def verify_against_digital_twin(device_id: str, observed_temp: float, observed_humidity: float) -> dict:
    twins = load_twins()
    now = time.time()
    twin = twins.get(
        device_id,
        {"expected_temp_c": 4.0, "expected_humidity_pct": 62.0, "last_updated_epoch": now - 60, "drift_strikes": 0},
    )

    elapsed_min = max(0.25, (now - twin["last_updated_epoch"]) / 60.0)
    temp_delta = abs(observed_temp - twin["expected_temp_c"])
    slew_rate = round(temp_delta / elapsed_min, 2)
    physics_violation = slew_rate > MAX_THERMAL_SLEW_C_PER_MIN or not (0.0 <= observed_temp <= 15.0)

    if physics_violation:
        twin["drift_strikes"] += 1
        status = "DIGITAL_TWIN_DIVERGENCE_ALERT"
        record_security_event(
            device_id,
            "HIGH",
            88,
            status,
            f"Observed={observed_temp}C vs Twin={twin['expected_temp_c']}C (slew={slew_rate}C/min)",
        )
    else:
        # Exponential moving average state sync with physical twin
        twin["expected_temp_c"] = round(0.8 * twin["expected_temp_c"] + 0.2 * observed_temp, 3)
        twin["expected_humidity_pct"] = round(0.8 * twin["expected_humidity_pct"] + 0.2 * observed_humidity, 3)
        twin["last_updated_epoch"] = now
        twin["drift_strikes"] = max(0, twin["drift_strikes"] - 1)
        status = "DIGITAL_TWIN_SYNCHRONIZED"
        record_security_event(
            device_id,
            "LOW",
            0,
            status,
            f"Twin synced at {twin['expected_temp_c']}C",
        )

    twins[device_id] = twin
    save_twins(twins)
    return {
        "event": "digital_twin_consistency_check",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "observed_temp_c": observed_temp,
        "twin_expected_temp_c": twin["expected_temp_c"],
        "thermal_slew_c_per_min": slew_rate,
        "physics_consistent": not physics_violation,
        "status": status,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Edge-to-Cloud Digital Twin State Verifier")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--temp", type=float, default=4.1)
    p.add_argument("--humidity", type=float, default=62.0)
    args = p.parse_args()
    print(json.dumps(verify_against_digital_twin(args.device, args.temp, args.humidity), indent=2))
