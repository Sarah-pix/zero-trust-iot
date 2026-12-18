import hmac
import hashlib
import time
from collections import deque

class DynamicIdentityVerifier:
    def __init__(self, device_secrets: dict[str, bytes], max_skew_seconds: int = 30):
        self.device_secrets = device_secrets
        self.max_skew_seconds = max_skew_seconds
        self.seen_nonces: dict[str, deque] = {}

    def verify(
        self,
        device_id: str,
        payload_bytes: bytes,
        provided_hmac: str,
        timestamp: float,
        nonce: str,
        mtls_cn: str | None = None,
    ) -> dict:
        now = time.time()

        if mtls_cn is not None and mtls_cn != device_id:
            return {"status": "SPOOFED", "verified": False, "reason": "mtls_cn_mismatch"}

        if abs(now - timestamp) > self.max_skew_seconds:
            return {"status": "EXPIRED", "verified": False, "reason": "timestamp_skew_exceeded"}

        history = self.seen_nonces.setdefault(device_id, deque(maxlen=500))
        if nonce in history:
            return {"status": "REPLAY_DETECTED", "verified": False, "reason": "duplicate_nonce"}
        history.append(nonce)

        secret = self.device_secrets.get(device_id)
        if not secret:
            return {"status": "UNVERIFIED", "verified": False, "reason": "unknown_device_identity"}

        expected = hmac.new(secret, payload_bytes, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, provided_hmac):
            return {"status": "INVALID_SIG", "verified": False, "reason": "hmac_mismatch"}

        return {"status": "VERIFIED", "verified": True, "reason": "mtls_hmac_freshness_ok"}
