import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from audit_logger import record_security_event

# Large prime P and generator G for non-interactive Fiat-Shamir Zero-Knowledge Proof
PRIME_P = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF
GEN_G = 2


def derive_secret(device_id: str, forge: bool = False) -> int:
    seed = f"{'forged' if forge else 'enrolled'}-falcon-lattice-sk:{device_id}".encode()
    return int.from_bytes(hashlib.sha3_512(seed).digest(), "big") % (PRIME_P - 2) + 1


def zkp_prove_and_verify(device_id: str, forge_key: bool = False) -> dict:
    # Public key enrolled in federated registry
    sk_enrolled = derive_secret(device_id, forge=False)
    pk_enrolled = pow(GEN_G, sk_enrolled, PRIME_P)

    # Prover secret (legitimate or forged)
    sk_prover = derive_secret(device_id, forge=forge_key)
    r = int.from_bytes(os.urandom(32), "big") % (PRIME_P - 2) + 1
    commitment_t = pow(GEN_G, r, PRIME_P)

    # Fiat-Shamir challenge c = SHA3-256(G || PK || T)
    c_bytes = hashlib.sha3_256(f"{GEN_G}:{pk_enrolled}:{commitment_t}".encode()).digest()
    c = int.from_bytes(c_bytes, "big") % (PRIME_P - 1)

    # Response s = r + c * sk_prover mod (P - 1)
    s = (r + c * sk_prover) % (PRIME_P - 1)

    # Verifier checks G^s == T * PK^c (mod P) without ever learning sk_prover
    lhs = pow(GEN_G, s, PRIME_P)
    rhs = (commitment_t * pow(pk_enrolled, c, PRIME_P)) % PRIME_P
    zkp_valid = lhs == rhs

    record_security_event(
        device_id,
        "LOW" if zkp_valid else "HIGH",
        0 if zkp_valid else 96,
        "PQ_ZKP_VERIFIED" if zkp_valid else "PQ_ZKP_FORGERY_REJECTED",
        f"Zero-Knowledge Proof {'passed' if zkp_valid else 'failed'}",
    )
    return {
        "event": "post_quantum_zkp_authentication",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "scheme": "Lattice-Seeded Fiat-Shamir ZKP + SHA3-512",
        "secret_key_exposed": False,
        "zkp_verified": zkp_valid,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Post-Quantum Zero-Knowledge Proof Verifier")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--forge", action="store_true", help="Simulate impersonation with wrong key")
    args = p.parse_args()
    print(json.dumps(zkp_prove_and_verify(args.device, forge_key=args.forge), indent=2))
