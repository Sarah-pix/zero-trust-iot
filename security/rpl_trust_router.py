import argparse
import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    from audit_logger import record_security_event as append_audit_record
except ImportError:
    append_audit_record = None

STATE_PATH = Path(__file__).with_name("rpl_topology_state.json")
SINK_SECRET = os.environ.get("RPL_SINK_SECRET", "zt-rpl-mobile-sink-key-2026").encode("utf-8")
TRUST_THRESHOLD = 0.50


def default_topology():
    return {
        "mobile_sink": {
            "sink_id": "mobile-sink-01",
            "current_gateway": "gateway-coldchain-north",
            "dio_seq": 100,
            "authenticated": True,
        },
        "nodes": {
            "sensor-relay-01": {
                "rank": 2,
                "etx": 1.2,
                "forwarded": 48,
                "dropped": 2,
                "crypto_valid": True,
                "trust_score": 0.92,
                "preferred_parent": "mobile-sink-01",
            },
            "sensor-relay-02": {
                "rank": 2,
                "etx": 1.4,
                "forwarded": 49,
                "dropped": 1,
                "crypto_valid": True,
                "trust_score": 0.95,
                "preferred_parent": "mobile-sink-01",
            },
            "quarantine-test-01": {
                "rank": 3,
                "etx": 1.3,
                "forwarded": 30,
                "dropped": 0,
                "crypto_valid": True,
                "trust_score": 0.96,
                "preferred_parent": "sensor-relay-01",
            },
        },
    }


def load_state():
    if not STATE_PATH.exists():
        state = default_topology()
        save_state(state)
        return state
    return json.loads(STATE_PATH.read_text(encoding="utf-8"))


def save_state(state):
    STATE_PATH.write_text(json.dumps(state, indent=2), encoding="utf-8")


def log_rpl_event(event_type, payload):
    record = {
        "event": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **payload,
    }
    print(json.dumps(record, indent=2))
    if append_audit_record:
        append_audit_record(record.get("node") or record.get("sink_id", "rpl-mesh"), "HIGH" if "rejected" in record["event"] or record.get("trusted") is False else "LOW", 90 if "rejected" in record["event"] or record.get("trusted") is False else 5, record["event"].upper(), str(record))


def compute_trust(node):
    total_pkts = max(1, node["forwarded"] + node["dropped"])
    forwarding_ratio = node["forwarded"] / total_pkts
    crypto_factor = 1.0 if node["crypto_valid"] else 0.0
    # Weighted trust score combining behavioral forwarding reliability + cryptographic integrity
    score = round((0.6 * forwarding_ratio) + (0.4 * crypto_factor), 3)
    node["trust_score"] = score
    return score


def sign_dio_beacon(sink_id, gateway, dio_seq, secret=SINK_SECRET):
    msg = f"{sink_id}:{gateway}:{dio_seq}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def roam_mobile_sink(state, new_gateway, spoofed=False):
    sink = state["mobile_sink"]
    new_seq = sink["dio_seq"] + 1
    secret = b"rogue-attacker-key" if spoofed else SINK_SECRET
    dio_mac = sign_dio_beacon(sink["sink_id"], new_gateway, new_seq, secret=secret)

    expected_mac = sign_dio_beacon(sink["sink_id"], new_gateway, new_seq, secret=SINK_SECRET)
    verified = hmac.compare_digest(dio_mac, expected_mac) and new_seq > sink["dio_seq"]

    if not verified:
        log_rpl_event(
            "rpl_rogue_sink_rejected",
            {
                "sink_id": sink["sink_id"],
                "claimed_gateway": new_gateway,
                "dio_seq": new_seq,
                "reason": "Invalid DIO HMAC-SHA256 signature from unauthenticated mobile sink",
            },
        )
        return

    old_gateway = sink["current_gateway"]
    sink["current_gateway"] = new_gateway
    sink["dio_seq"] = new_seq
    sink["authenticated"] = True
    save_state(state)

    log_rpl_event(
        "rpl_mobile_sink_handoff",
        {
            "sink_id": sink["sink_id"],
            "from_gateway": old_gateway,
            "to_gateway": new_gateway,
            "dio_seq": new_seq,
            "auth_status": "VERIFIED_DIO_HMAC",
        },
    )


def evaluate_parent_routing(state, child_id):
    nodes = state["nodes"]
    child = nodes[child_id]
    current_parent = child["preferred_parent"]

    # Candidate relays (Rank 2)
    candidates = [
        (nid, n)
        for nid, n in nodes.items()
        if nid != child_id and n["rank"] < child["rank"]
    ]

    best_parent = None
    best_metric = float("inf")
    for nid, n in candidates:
        t_score = compute_trust(n)
        if t_score < TRUST_THRESHOLD:
            continue
        # Trust-aware Objective Function: lower composite cost = better parent
        composite_cost = round(n["etx"] / max(0.01, t_score), 3)
        if composite_cost < best_metric:
            best_metric = composite_cost
            best_parent = nid

    old_parent = current_parent
    child["preferred_parent"] = best_parent or "NONE_ISOLATED"
    save_state(state)

    log_rpl_event(
        "rpl_parent_selection",
        {
            "node": child_id,
            "previous_parent": old_parent,
            "selected_parent": child["preferred_parent"],
            "composite_of_cost": best_metric if best_parent else None,
            "relay_trust_scores": {nid: n["trust_score"] for nid, n in candidates},
        },
    )


def simulate_relay_attack(state, relay_id, mode):
    relay = state["nodes"][relay_id]
    if mode == "blackhole":
        relay["dropped"] += 45
    elif mode == "tamper":
        relay["crypto_valid"] = False
    elif mode == "restore":
        relay["forwarded"] = 50
        relay["dropped"] = 0
        relay["crypto_valid"] = True

    new_trust = compute_trust(relay)
    save_state(state)
    log_rpl_event(
        "rpl_node_trust_updated",
        {
            "node": relay_id,
            "mode": mode,
            "trust_score": new_trust,
            "trusted": new_trust >= TRUST_THRESHOLD,
        },
    )
    evaluate_parent_routing(state, "quarantine-test-01")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Trust-Aware RPL & Mobile Sink Authentication")
    parser.add_argument("--roam", help="Move mobile sink to a new gateway zone")
    parser.add_argument("--spoof-sink", action="store_true", help="Simulate rogue mobile sink DIO beacon")
    parser.add_argument("--attack-relay", default="sensor-relay-01", help="Target relay node")
    parser.add_argument("--mode", choices=["blackhole", "tamper", "restore"], help="Simulate relay behavior")
    parser.add_argument("--route", default="quarantine-test-01", help="Evaluate parent route for child node")
    args = parser.parse_args()

    topo = load_state()
    if args.roam:
        roam_mobile_sink(topo, args.roam, spoofed=args.spoof_sink)
    elif args.mode:
        simulate_relay_attack(topo, args.attack_relay, args.mode)
    else:
        evaluate_parent_routing(topo, args.route)
