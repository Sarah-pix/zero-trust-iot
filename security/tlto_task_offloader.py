import argparse
import json
from datetime import datetime, timezone
from audit_logger import record_security_event

TIERS = {
    "LOCAL_EDGE_DEVICE": {"trust": 0.96, "latency_ms": 4, "max_cpu_load": 0.65},
    "FOG_VALIDATOR_FN1": {"trust": 0.93, "latency_ms": 14, "max_cpu_load": 0.85},
    "CONSORTIUM_CLOUD": {"trust": 0.88, "latency_ms": 58, "max_cpu_load": 0.98},
}


def select_offload_target(device_id: str, payload_confidential: bool, current_cpu_load: float, max_latency_ms: int) -> dict:
    best_target = None
    best_score = -1.0
    evaluated = {}

    for tier, meta in TIERS.items():
        # Confidential tasks cannot leave Edge/Fog when cloud trust < 0.90
        if payload_confidential and tier == "CONSORTIUM_CLOUD":
            evaluated[tier] = "BLOCKED_CONFIDENTIALITY_POLICY"
            continue
        if meta["latency_ms"] > max_latency_ms or current_cpu_load > meta["max_cpu_load"] and tier == "LOCAL_EDGE_DEVICE":
            evaluated[tier] = "SKIPPED_LATENCY_OR_CPU_CAP"
            continue

        latency_score = max(0.0, 1.0 - (meta["latency_ms"] / max(1, max_latency_ms)))
        composite = round(0.65 * meta["trust"] + 0.35 * latency_score, 3)
        evaluated[tier] = composite
        if composite > best_score:
            best_score = composite
            best_target = tier

    chosen = best_target or "LOCAL_EDGE_FALLBACK"
    record_security_event(
        device_id,
        "LOW",
        5,
        f"TLTO_OFFLOAD_{chosen}",
        f"cpu={current_cpu_load}, max_lat={max_latency_ms}ms, score={best_score}",
    )
    return {
        "event": "tlto_task_offloading_decision",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "confidential": payload_confidential,
        "selected_execution_tier": chosen,
        "utility_score": best_score,
        "candidates": evaluated,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Trust & Latency-Aware Task Offloading (TLTO)")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--confidential", action="store_true")
    p.add_argument("--cpu-load", type=float, default=0.78)
    p.add_argument("--max-latency", type=int, default=30)
    args = p.parse_args()
    print(json.dumps(select_offload_target(args.device, args.confidential, args.cpu_load, args.max_latency), indent=2))
