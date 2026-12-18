import time


class CertificateLifecycleManager:
    def __init__(self, warn_days: int = 14):
        self.warn_seconds = warn_days * 86400
        self.registry: dict[str, dict] = {}
        self.crl: set[str] = set()

    def register_cert(self, device_id: str, serial: str, expires_at: float) -> None:
        self.registry[device_id] = {"serial": serial, "expires_at": expires_at}

    def revoke(self, serial: str, reason: str = "Compromised") -> dict:
        self.crl.add(serial)
        return {"serial": serial, "revoked": True, "reason": reason, "at": round(time.time(), 2)}

    def check(self, device_id: str, now: float | None = None) -> dict:
        now = now or time.time()
        cert = self.registry.get(device_id)
        if not cert:
            return {"status": "UNKNOWN_CERT", "allowed": False}
        if cert["serial"] in self.crl:
            return {"status": "REVOKED_CERT", "allowed": False, "serial": cert["serial"]}
        remaining = cert["expires_at"] - now
        if remaining <= 0:
            return {"status": "EXPIRED_CERT", "allowed": False, "serial": cert["serial"]}
        warning = remaining <= self.warn_seconds
        return {
            "status": "EXPIRING_SOON" if warning else "VALID",
            "allowed": True,
            "serial": cert["serial"],
            "days_remaining": round(remaining / 86400, 1),
        }


if __name__ == "__main__":
    cm = CertificateLifecycleManager(warn_days=14)
    now = time.time()
    cm.register_cert("iot-01", "SN-1001", now + 30 * 86400)
    cm.register_cert("iot-02", "SN-1002", now + 5 * 86400)
    cm.register_cert("iot-03", "SN-1003", now - 3600)
    cm.revoke("SN-1001", "Suspected key extraction")
    for dev in ("iot-01", "iot-02", "iot-03"):
        print(dev, "->", cm.check(dev, now))
