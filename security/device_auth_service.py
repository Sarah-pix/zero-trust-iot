
import json
import os
from pathlib import Path

from device_identity import ChallengeManager, sign_challenge


PROJECT_ROOT = Path(__file__).resolve().parent.parent
REGISTRY_PATH = Path(os.environ.get(
    "DEVICE_REGISTRY_PATH", str(PROJECT_ROOT / "security" / "device_registry.json")
))
SECRETS_DIR = Path(os.environ.get(
    "DEVICE_SECRETS_DIR", str(PROJECT_ROOT / "secrets")
))


class DeviceAuthService:
    """Local prototype for registered-device challenge authentication."""

    def __init__(self, ttl_seconds=60):
        self.manager = ChallengeManager(ttl_seconds=ttl_seconds)
        self.registry = json.loads(REGISTRY_PATH.read_text())

    def _load_key(self, device_id):
        if device_id not in self.registry:
            return None

        # Device IDs are selected from the registry, not used as arbitrary paths.
        key_path = SECRETS_DIR / f"{device_id}.key"
        if not key_path.is_file():
            return None

        try:
            key_text = key_path.read_text().strip()
            key = bytes.fromhex(key_text)
        except (OSError, ValueError):
            return None

        if len(key) < 32:
            return None

        return key

    def issue_challenge(self, device_id):
        if self._load_key(device_id) is None:
            return None

        return self.manager.issue(device_id)

    def verify_telemetry(self, device_id, challenge, response, payload):
        key = self._load_key(device_id)
        if key is None:
            return False

        return self.manager.verify(
            device_id=device_id,
            challenge=challenge,
            response=response,
            secret_key=key,
            payload=payload,
        )

    def sign_for_local_test(self, device_id, challenge, payload):
        """Test helper only; do not expose this as a server endpoint."""
        key = self._load_key(device_id)
        if key is None:
            raise ValueError("Device is not registered or has no configured key")

        return sign_challenge(
            device_id,
            challenge,
            key,
            payload=payload,
        )
