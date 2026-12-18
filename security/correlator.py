import time
from collections import defaultdict, deque


class SecurityEventCorrelator:
    def __init__(self, window_seconds: float = 120.0):
        self.window_seconds = window_seconds
        self.events_by_device: dict[str, deque[dict]] = defaultdict(deque)
        self.incidents: list[dict] = []

    def ingest(self, device_id: str, event_type: str, details: str = "", now: float | None = None) -> dict | None:
        now = now or time.time()
        q = self.events_by_device[device_id]
        q.append({"timestamp": now, "type": event_type, "details": details})
        while q and (now - q[0]["timestamp"]) > self.window_seconds:
            q.popleft()

        types = {e["type"] for e in q}
        if len(types) >= 2 and ("UNAUTHORIZED_CROSS_NS" in types or "AI_ANOMALY_HIGH" in types):
            incident = {
                "incident_id": f"INC-{len(self.incidents) + 1:04d}",
                "device_id": device_id,
                "severity": "CRITICAL" if len(types) >= 3 else "HIGH",
                "attack_chain": sorted(types),
                "event_count": len(q),
                "created_at": round(now, 3),
                "timeline": list(q),
            }
            self.incidents.append(incident)
            return incident
        return None


if __name__ == "__main__":
    corr = SecurityEventCorrelator(window_seconds=120)
    print("Step 1:", corr.ingest("iot-01", "REPLAY_DETECTED", "Duplicate nonce n-42"))
    print("Step 2:", corr.ingest("iot-01", "UNAUTHORIZED_CROSS_NS", "seg-iot -> seg-ot-scada:502"))
