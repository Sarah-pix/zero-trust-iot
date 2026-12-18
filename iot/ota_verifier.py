import hashlib
import hmac


class OTAFirmwareVerifier:
    def __init__(self, signing_key: bytes):
        self.signing_key = signing_key

    def sign_firmware(self, firmware_bytes: bytes) -> str:
        return hmac.new(self.signing_key, firmware_bytes, hashlib.sha256).hexdigest()

    def _parse_ver(self, v: str) -> tuple[int, ...]:
        return tuple(int(p) for p in v.split("."))

    def verify_update(
        self,
        current_version: str,
        new_version: str,
        firmware_bytes: bytes,
        signature: str,
    ) -> dict:
        expected_sig = self.sign_firmware(firmware_bytes)
        if not hmac.compare_digest(expected_sig, signature):
            return {"allowed": False, "reason": "INVALID_SIGNATURE"}
        if self._parse_ver(new_version) <= self._parse_ver(current_version):
            return {"allowed": False, "reason": "DOWNGRADE_OR_DUPLICATE_BLOCKED"}
        return {
            "allowed": True,
            "reason": "VERIFIED_UPGRADE",
            "sha256": hashlib.sha256(firmware_bytes).hexdigest(),
            "new_version": new_version,
        }


if __name__ == "__main__":
    verifier = OTAFirmwareVerifier(b"ota-master-key-2026")
    fw = b"ESP32_FIRMWARE_IMAGE_v1.2.0"
    sig = verifier.sign_firmware(fw)
    print("Valid upgrade  :", verifier.verify_update("1.0.0", "1.2.0", fw, sig))
    print("Tampered image :", verifier.verify_update("1.0.0", "1.2.0", b"EVIL_PAYLOAD", sig))
    print("Downgrade      :", verifier.verify_update("1.2.0", "1.0.0", fw, sig))
