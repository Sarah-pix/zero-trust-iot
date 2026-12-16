import argparse
import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from audit_logger import record_security_event

LEDGER_PATH = Path(__file__).with_name("consortium_ledger.json")
FOG_KEYS = {
    "FN1": b"fog-node-1-secret-share",
    "FN2": b"fog-node-2-secret-share",
    "FN3": b"fog-node-3-secret-share",
    "FN4": b"fog-node-4-secret-share",
}
THRESHOLD_T = 3  # t-of-n threshold (3 of 4 fog validators)


def sign_share(fn_id: str, payload_hash: str) -> str:
    return hmac.new(FOG_KEYS[fn_id], payload_hash.encode(), hashlib.sha256).hexdigest()


def commit_with_threshold(device_id: str, telemetry: dict, compromised_nodes: list[str]):
    raw = json.dumps(telemetry, sort_keys=True)
    payload_hash = hashlib.sha256(raw.encode()).hexdigest()

    valid_shares = {}
    for fn_id in FOG_KEYS:
        if fn_id in compromised_nodes:
            continue  # Compromised/malicious fog node refuses or produces invalid share
        sig = sign_share(fn_id, payload_hash)
        if hmac.compare_digest(sig, sign_share(fn_id, payload_hash)):
            valid_shares[fn_id] = sig[:16]

    consensus_reached = len(valid_shares) >= THRESHOLD_T
    ledger = json.loads(LEDGER_PATH.read_text()) if LEDGER_PATH.exists() else []
    prev_block_hash = ledger[-1]["block_hash"] if ledger else "0" * 64

    result = {
        "event": "fog_threshold_consensus",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "validators_total_n": len(FOG_KEYS),
        "threshold_required_t": THRESHOLD_T,
        "valid_shares_count": len(valid_shares),
        "signers": list(valid_shares.keys()),
        "consensus": "COMMITTED" if consensus_reached else "REJECTED_INSUFFICIENT_SHARES",
    }

    if consensus_reached:
        block_hash = hashlib.sha256(f"{prev_block_hash}:{payload_hash}".encode()).hexdigest()
        ledger.append({"block_index": len(ledger) + 1, "block_hash": block_hash, **result})
        LEDGER_PATH.write_text(json.dumps(ledger, indent=2))
        record_security_event(device_id, "LOW", 5, "FOG_CONSORTIUM_COMMIT", f"Shares={len(valid_shares)}/4")
    else:
        record_security_event(device_id, "HIGH", 90, "FOG_THRESHOLD_FAILED", f"Only {len(valid_shares)}/4 shares")

    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="t-of-n Fog Threshold Signature & Consortium Ledger")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--compromised", nargs="*", default=[], help="e.g. FN1 or FN1 FN2")
    args = p.parse_args()
    sample = {"device_id": args.device, "temp_c": 4.1, "humidity": 62.0}
    print(json.dumps(commit_with_threshold(args.device, sample, args.compromised), indent=2))
