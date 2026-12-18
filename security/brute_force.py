import time
from collections import defaultdict, deque


class BruteForceDetector:
    def __init__(self, max_failures: int = 5, window_seconds: float = 60.0):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.failures: dict[str, deque[float]] = defaultdict(deque)

    def record_failure(self, source_id: str, now: float | None = None) -> dict:
        now = now or time.time()
        q = self.failures[source_id]
        q.append(now)
        while q and (now - q[0]) > self.window_seconds:
            q.popleft()
        triggered = len(q) >= self.max_failures
        return {
            "source_id": source_id,
            "failures_in_window": len(q),
            "brute_force_detected": triggered,
            "action": "QUARANTINE" if triggered else "ALERT",
        }

    def reset(self, source_id: str) -> None:
        self.failures.pop(source_id, None)


if __name__ == "__main__":
    bfd = BruteForceDetector(max_failures=3, window_seconds=30)
    for i in range(4):
        print(f"Attempt {i+1}:", bfd.record_failure("iot-rogue-99"))
