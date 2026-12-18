import time
import numpy as np
from sklearn.ensemble import IsolationForest


class TelemetryAnomalyDetector:
    def __init__(self, contamination: float = 0.05):
        self.model = IsolationForest(
            n_estimators=50,
            contamination=contamination,
            random_state=42,
        )
        self.trained = False

    def fit_baseline(self, samples: list[list[float]]) -> None:
        """Train on normal [temperature_c, humidity_percent, battery_percent, interval_s] vectors."""
        self.model.fit(np.array(samples, dtype=float))
        self.trained = True

    def score(self, temp_c: float, humidity: float, battery: float, interval_s: float) -> dict:
        if not self.trained:
            raise RuntimeError("Call fit_baseline() before scoring telemetry.")
        x = np.array([[temp_c, humidity, battery, interval_s]], dtype=float)
        t0 = time.perf_counter()
        pred = self.model.predict(x)[0]          # 1 = normal, -1 = anomaly
        raw_score = float(self.model.decision_function(x)[0])
        latency_ms = (time.perf_counter() - t0) * 1000
        return {
            "is_anomaly": bool(pred == -1),
            "anomaly_score": round(raw_score, 4),
            "suggested_risk": "HIGH" if raw_score < -0.15 else ("MEDIUM" if pred == -1 else "LOW"),
            "latency_ms": round(latency_ms, 4),
        }


if __name__ == "__main__":
    rng = np.random.default_rng(42)
    # 300 normal IoT readings: ~25C, ~50% humidity, ~90% battery, ~5s interval
    normal = np.column_stack([
        rng.normal(25.0, 1.2, 300),
        rng.normal(50.0, 3.0, 300),
        rng.normal(90.0, 2.0, 300),
        rng.normal(5.0, 0.3, 300),
    ]).tolist()

    det = TelemetryAnomalyDetector()
    det.fit_baseline(normal)

    print("Normal reading :", det.score(25.2, 49.5, 89.0, 5.1))
    print("Drift/Medium   :", det.score(31.0, 62.0, 75.0, 3.5))
    print("Attack/Burst   :", det.score(78.5, 10.0, 12.0, 0.1))
