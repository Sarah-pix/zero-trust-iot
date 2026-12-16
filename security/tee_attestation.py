import argparse
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from audit_logger import record_security_event

APPROVED_MRENCLAVE = hashlib.sha256(b"zt-iot-gateway-enclave-v1.8-clean-binary").hexdigest()
TEE_ATTESTATION_KEY = b"hardware-root-of-trust-quote-key"


def attest_enclave(node_id: str, tampered_firmware: bool = False) -> dict:
    nonce = os.urandom(12).hex()
    measured_binary = (
        b"malicious-hardware-trojan-injected-binary"
        if tampered_firmware
        else b"zt-iot-gateway-enclave-v1.8-clean-binary"
    )
    mrenclave = hashlib.sha256(measured_binary).hexdigest()
    quote_sig = hmac.new(TEE_ATTESTATION_KEY, f"{node_id}:{mrenclave}:{nonce}".encode(), hashlib.sha256).hexdigest()

    measurement_ok = hmac.compare_digest(mrenclave, APPROVED_MRENCLAVE)
    record_security_event(
        node_id,
        "LOW" if measurement_ok else "HIGH",
        0 if measurement_ok else 98,
        "TEE_ATTESTATION_PASSED" if measurement_ok else "TEE_FIRMWARE_TAMPER_DETECTED",
        f"MRENCLAVE={mrenclave[:16]}...",
    )
    return {
        "event": "tee_remote_attestation",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node_id": node_id,
        "mrenclave": mrenclave,
        "expected_mrenclave": APPROVED_MRENCLAVE,
        "quote_signature": quote_sig[:24],
        "enclave_trusted": measurement_ok,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="TEE Remote Enclave Attestation")
    p.add_argument("--node", default="edge-gateway-01")
    p.add_argument("--tamper", action="store_true", help="Simulate firmware/hardware trojan modification")
    args = p.parse_args()
    print(json.dumps(attest_enclave(args.node, tampered_firmware=args.tamper), indent=2))
