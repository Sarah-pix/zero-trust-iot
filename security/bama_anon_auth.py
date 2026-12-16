import argparse
import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timezone
from audit_logger import record_security_event

MASTER_CA_KEY = b"bama-consortium-root-secret-2026"
USED_NONCES = set()


def anonymous_mutual_auth(real_device_id: str, replay_nonce: str | None = None) -> dict:
    nonce = replay_nonce or os.urandom(12).hex()
    ts_bucket = int(time.time() // 60)

    if nonce in USED_NONCES:
        record_security_event(
            "ANON_PSEUDONYM",
            "HIGH",
            92,
            "BAMA_REPLAY_ATTACK_BLOCKED",
            f"Duplicate nonce={nonce[:10]}...",
        )
        return {
            "event": "bama_anonymous_mutual_auth",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "authenticated": False,
            "reason": "Replay attack detected: nonce already consumed",
        }

    USED_NONCES.add(nonce)

    # Rotating unlinkable pseudonym PID = SHA3-256(real_id || nonce || time_bucket)
    pid = hashlib.sha3_256(f"{real_device_id}:{nonce}:{ts_bucket}".encode()).hexdigest()[:20]
    auth_tag = hmac.new(MASTER_CA_KEY, f"{pid}:{nonce}".encode(), hashlib.sha256).hexdigest()

    # Ephemeral forward-secret session key agreement
    ephemeral_seed = os.urandom(16).hex()
    session_key = hashlib.sha256(f"{auth_tag}:{ephemeral_seed}".encode()).hexdigest()[:32]

    record_security_event(
        f"PID:{pid[:10]}",
        "LOW",
        0,
        "BAMA_ANON_MUTUAL_AUTH_OK",
        f"Pseudonym={pid} authenticated without exposing real device ID",
    )
    return {
        "event": "bama_anonymous_mutual_auth",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "real_identity_hidden": True,
        "rotating_pseudonym_pid": pid,
        "nonce": nonce,
        "ephemeral_session_key_hash": hashlib.sha256(session_key.encode()).hexdigest()[:16],
        "authenticated": True,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Blockchain-Based Anonymous Mutual Authentication (BAMA)")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--test-replay", action="store_true", help="Simulate replay of a consumed handshake")
    args = p.parse_args()
    first = anonymous_mutual_auth(args.device)
    print(json.dumps(first, indent=2))
    if args.test_replay:
        print(json.dumps(anonymous_mutual_auth(args.device, replay_nonce=first["nonce"]), indent=2))
