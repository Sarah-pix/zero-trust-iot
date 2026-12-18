import time
from dataclasses import dataclass, field


@dataclass
class DeviceProfile:
    device_id: str
    score: float = 100.0
    last_updated: float = field(default_factory=time.time)
    auth_failures: int = 0
    clean_streak: int = 0
    history: list[dict] = field(default_factory=list)


class DynamicTrustScoreManager:
    PENALTIES = {
        "REPLAY_DETECTED": 35.0,
        "INVALID_SIG": 40.0,
        "EXPIRED_CERT": 50.0,
        "REVOKED_CERT": 100.0,
        "BRUTE_FORCE": 45.0,
        "AI_ANOMALY_HIGH": 30.0,
        "AI_ANOMALY_MEDIUM": 15.0,
        "UNAUTHORIZED_NS": 35.0,
    }

    def __init__(self, recovery_per_clean: float = 1.5):
        self.profiles: dict[str, DeviceProfile] = {}
        self.recovery_per_clean = recovery_per_clean

    def _get(self, device_id: str) -> DeviceProfile:
        if device_id not in self.profiles:
            self.profiles[device_id] = DeviceProfile(device_id=device_id)
        return self.profiles[device_id]

    def record_event(self, device_id: str, event_type: str) -> dict:
        p = self._get(device_id)
        now = time.time()
        delta = 0.0

        if event_type == "CLEAN":
            p.clean_streak += 1
            delta = min(self.recovery_per_clean, 100.0 - p.score)
            p.score = min(100.0, p.score + delta)
            if p.clean_streak >= 5:
                p.auth_failures = 0
        else:
            p.clean_streak = 0
            penalty = self.PENALTIES.get(event_type, 10.0)
            delta = -min(penalty, p.score)
            p.score = max(0.0, p.score + delta)
            if event_type in {"INVALID_SIG", "REPLAY_DETECTED", "BRUTE_FORCE"}:
                p.auth_failures += 1

        p.last_updated = now
        level = "TRUSTED" if p.score >= 75 else ("MONITOR" if p.score >= 40 else "UNTRUSTED")
        entry = {
            "timestamp": round(now, 3),
            "event": event_type,
            "delta": round(delta, 2),
            "score": round(p.score, 2),
            "trust_level": level,
        }
        p.history.append(entry)
        p.history = p.history[-50:]
        return {"device_id": device_id, **entry, "auth_failures": p.auth_failures}


if __name__ == "__main__":
    mgr = DynamicTrustScoreManager()
    print("Clean    :", mgr.record_event("iot-01", "CLEAN"))
    print("Replay   :", mgr.record_event("iot-01", "REPLAY_DETECTED"))
    print("AI High  :", mgr.record_event("iot-01", "AI_ANOMALY_HIGH"))
    print("Recovery :", mgr.record_event("iot-01", "CLEAN"))
