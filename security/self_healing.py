import time

class AutoHealingController:
    def __init__(self, clean_threshold: int = 5, cooldown_seconds: int = 60):
        self.clean_threshold = clean_threshold
        self.cooldown_seconds = cooldown_seconds
        self.clean_streak: dict[str, int] = {}
        self.quarantined_at: dict[str, float] = {}

    def mark_quarantined(self, device_id: str) -> None:
        self.quarantined_at[device_id] = time.time()
        self.clean_streak[device_id] = 0

    def should_release(self, device_id: str, risk_level: str, identity_verified: bool) -> bool:
        if risk_level == "LOW" and identity_verified:
            self.clean_streak[device_id] = self.clean_streak.get(device_id, 0) + 1
        else:
            self.clean_streak[device_id] = 0
            return False

        elapsed = time.time() - self.quarantined_at.get(device_id, time.time())
        if self.clean_streak[device_id] >= self.clean_threshold and elapsed >= self.cooldown_seconds:
            self.quarantined_at.pop(device_id, None)
            self.clean_streak[device_id] = 0
            return True
        return False
