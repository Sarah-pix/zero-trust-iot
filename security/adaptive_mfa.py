import argparse
import hashlib
import hmac
import json
import struct
import time
from datetime import datetime, timezone
from audit_logger import record_security_event

MFA_SECRET = b"zt-operator-totp-secret-2026"


def generate_totp(timestep: int | None = None) -> str:
    step = timestep if timestep is not None else int(time.time() // 30)
    digest = hmac.new(MFA_SECRET, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_adaptive_access(user_id: str, action: str, risk_level: str, otp_code: str | None = None) -> dict:
    requires_mfa = risk_level.upper() in {"MEDIUM", "HIGH"} or action in {"RECOVER_QUARANTINE", "GRANT_JIT"}
    current_otp = generate_totp()

    if not requires_mfa:
        granted = True
        mode = "FRICTIONLESS_LOW_RISK_PASS"
    else:
        granted = otp_code is not None and hmac.compare_digest(otp_code, current_otp)
        mode = "STEP_UP_TOTP_VERIFIED" if granted else "STEP_UP_TOTP_REQUIRED_OR_INVALID"

    result = {
        "event": "adaptive_mfa_evaluation",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user_id": user_id,
        "action": action,
        "risk_level": risk_level.upper(),
        "mfa_required": requires_mfa,
        "access_granted": granted,
        "auth_mode": mode,
        "demo_valid_totp": current_otp,
    }
    record_security_event(
        user_id,
        risk_level.upper(),
        10 if granted else 80,
        f"ADAPTIVE_MFA_{'ALLOW' if granted else 'DENY'}",
        mode,
    )
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Risk-Adaptive Multi-Factor Authentication")
    p.add_argument("--user", default="admin-saniya")
    p.add_argument("--action", default="GRANT_JIT")
    p.add_argument("--risk", default="MEDIUM", choices=["LOW", "MEDIUM", "HIGH"])
    p.add_argument("--otp", default=None, help="6-digit TOTP code (or 'auto' to test valid step-up)")
    args = p.parse_args()
    supplied = generate_totp() if args.otp == "auto" else args.otp
    print(json.dumps(verify_adaptive_access(args.user, args.action, args.risk, supplied), indent=2))
