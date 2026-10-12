
import hashlib
import hmac
import json
import secrets
import time
import threading

CHALLENGE_TTL_SECONDS = 60


def _message(device_id, challenge, payload=None):
    """Build a stable message; optionally bind authentication to telemetry."""
    if not isinstance(device_id, str) or not device_id.strip():
        raise ValueError("Invalid device_id")
    if not isinstance(challenge, str) or not challenge:
        raise ValueError("Invalid challenge")

    parts = [device_id, challenge]

    if payload is not None:
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a dictionary")
        canonical_payload = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        payload_digest = hashlib.sha256(canonical_payload).hexdigest()
        parts.append(payload_digest)

    return ":".join(parts).encode("utf-8")


def sign_challenge(device_id, challenge, secret_key, payload=None):
    """Sign a challenge, optionally binding the signature to telemetry."""
    if not isinstance(secret_key, bytes) or len(secret_key) < 32:
        raise ValueError("Secret key must be at least 32 bytes")

    message = _message(device_id, challenge, payload)
    return hmac.new(secret_key, message, hashlib.sha256).hexdigest()


class ChallengeManager:
    """In-memory, expiring, single-use challenge verifier."""

    def __init__(self, ttl_seconds=CHALLENGE_TTL_SECONDS):
        if (
            not isinstance(ttl_seconds, (int, float))
            or isinstance(ttl_seconds, bool)
            or ttl_seconds <= 0
        ):
            raise ValueError("ttl_seconds must be positive")

        self.ttl_seconds = ttl_seconds
        self._challenges = {}
        self._lock = threading.Lock()

    def issue(self, device_id):
        if not isinstance(device_id, str) or not device_id.strip():
            raise ValueError("Invalid device_id")

        challenge = secrets.token_hex(32)
        with self._lock:
            self._challenges[(device_id, challenge)] = (
                time.monotonic() + self.ttl_seconds
            )
        return challenge

    def verify(
        self, device_id, challenge, response, secret_key, payload=None
    ):
        if not all(
            isinstance(value, str) and value
            for value in (device_id, challenge, response)
        ):
            return False

        if not isinstance(secret_key, bytes) or len(secret_key) < 32:
            return False

        key = (device_id, challenge)
        with self._lock:
            expires_at = self._challenges.pop(key, None)

        # Each challenge is consumed even when verification fails.
        if expires_at is None or time.monotonic() > expires_at:
            return False

        try:
            expected = sign_challenge(
                device_id, challenge, secret_key, payload=payload
            )
        except (TypeError, ValueError):
            return False

        return hmac.compare_digest(expected, response)
