import argparse
import hashlib
import json
from datetime import datetime, timezone
from audit_logger import record_security_event

MAX_REQ_PER_SEC = 10
FIXED_FRAME_BYTES = 256


def inspect_and_pad_frame(device_id: str, payload: dict, req_rate_per_sec: int, power_draw_mw: float) -> dict:
    # 1. DDoS flood rate guard
    if req_rate_per_sec > MAX_REQ_PER_SEC:
        record_security_event(device_id, "HIGH", 90, "DDOS_RATE_LIMIT_DROPPED", f"rate={req_rate_per_sec}/s > {MAX_REQ_PER_SEC}/s")
        return {"status": "DROPPED_DOS_FLOOD", "device_id": device_id, "rate_per_sec": req_rate_per_sec}

    # 2. Side-channel anomalous power/timing leak guard
    if power_draw_mw > 450.0:
        record_security_event(device_id, "HIGH", 85, "SIDE_CHANNEL_POWER_ANOMALY", f"power={power_draw_mw}mW")
        return {"status": "ISOLATED_SIDE_CHANNEL_LEAK", "device_id": device_id, "power_mw": power_draw_mw}

    # 3. Anti-sniffing fixed-length traffic padding (masks payload size metadata)
    raw = json.dumps(payload, separators=(",", ":"))
    pad_len = max(0, FIXED_FRAME_BYTES - len(raw))
    padded_frame = raw + ("#" * pad_len)

    record_security_event(device_id, "LOW", 0, "TRAFFIC_SHIELD_PADDED_OK", f"frame_bytes={len(padded_frame)}")
    return {
        "event": "traffic_shield_protection",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "status": "FORWARDED_CONSTANT_SIZE_FRAME",
        "original_bytes": len(raw),
        "padded_frame_bytes": len(padded_frame),
        "frame_digest": hashlib.sha256(padded_frame.encode()).hexdigest()[:16],
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="DoS Rate-Limit, Side-Channel Guard & Traffic Padding")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--rate", type=int, default=2, help="Requests per second")
    p.add_argument("--power", type=float, default=145.0, help="Device power draw in mW")
    args = p.parse_args()
    print(json.dumps(inspect_and_pad_frame(args.device, {"temp": 4.0}, args.rate, args.power), indent=2))
