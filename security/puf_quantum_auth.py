import argparse
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from audit_logger import record_security_event

PUF_SILICON_SEEDS = {
    "quarantine-test-01": b"puf-sram-fingerprint-qt01-9f8e7d",
    "sensor-relay-01": b"puf-sram-fingerprint-sr01-3a2b1c",
    "sensor-relay-02": b"puf-sram-fingerprint-sr02-7c6d5e",
}


def puf_evaluate(device_id: str, challenge_hex: str, cloned_hardware: bool = False) -> str:
    seed = b"attacker-cloned-chip-0000" if cloned_hardware else PUF_SILICON_SEEDS.get(device_id, b"unknown")
    # Simulate physical silicon response via SHA3-256 (quantum-resistant hash primitive)
    return hashlib.sha3_256(seed + bytes.fromhex(challenge_hex)).hexdigest()


def bidirectional_handshake(device_id: str, cloned_hardware: bool = False) -> dict:
    challenge_c1 = os.urandom(16).hex()
    nonce_n1 = os.urandom(8).hex()

    # Step 1: Device derives PUF response R1 and sends quantum-safe hash commitment
    r1_device = puf_evaluate(device_id, challenge_c1, cloned_hardware=cloned_hardware)
    device_proof = hashlib.sha3_256(f"{device_id}:{r1_device}:{nonce_n1}".encode()).hexdigest()

    # Step 2: Edge Gateway verifies against enrolled CRP model
    r1_expected = puf_evaluate(device_id, challenge_c1, cloned_hardware=False)
    expected_proof = hashlib.sha3_256(f"{device_id}:{r1_expected}:{nonce_n1}".encode()).hexdigest()
    device_verified = hmac.compare_digest(device_proof, expected_proof)

    # Step 3: Gateway sends mutual authentication token back to device
    gateway_ack = hashlib.sha3_256(f"GW_AUTH:{r1_expected}:{challenge_c1}".encode()).hexdigest()[:24] if device_verified else None

    result = {
        "event": "puf_quantum_bidirectional_auth",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "primitive": "PUF-CRP + SHA3-256",
        "challenge": challenge_c1,
        "authenticated": device_verified,
        "mutual_gateway_token": gateway_ack,
    }
    record_security_event(
        device_id,
        "LOW" if device_verified else "HIGH",
        0 if device_verified else 95,
        "PUF_AUTH_SUCCESS" if device_verified else "PUF_CLONE_REJECTED",
        f"Bidirectional PUF handshake {'verified' if device_verified else 'failed'}",
    )
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="PUF-Backed Quantum-Resistant Bidirectional Auth")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--clone", action="store_true", help="Simulate physical hardware cloning/tampering")
    args = p.parse_args()
    print(json.dumps(bidirectional_handshake(args.device, cloned_hardware=args.clone), indent=2))
