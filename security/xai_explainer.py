import numpy as np


class ExplainableSecurityAI:
    FEATURES = ["temperature_c", "humidity_percent", "battery_percent", "interval_s"]

    def __init__(self, means: list[float], stds: list[float], min_consecutive: int = 2):
        self.means = np.array(means, dtype=float)
        self.stds = np.maximum(np.array(stds, dtype=float), 1e-6)
        self.min_consecutive = min_consecutive
        self.streaks: dict[str, int] = {}

    def explain(self, device_id: str, values: list[float], is_anomaly: bool) -> dict:
        x = np.array(values, dtype=float)
        z_scores = np.abs((x - self.means) / self.stds)
        total_z = float(np.sum(z_scores)) or 1.0
        contributions = {
            name: {
                "value": round(float(val), 2),
                "z_score": round(float(z), 2),
                "contribution_pct": round(float(z / total_z * 100), 1),
            }
            for name, val, z in zip(self.FEATURES, x, z_scores)
        }
        top_feature = max(contributions.items(), key=lambda kv: kv[1]["z_score"])[0]

        # False-positive reduction: require consecutive anomalies unless deviation is extreme
        if is_anomaly:
            self.streaks[device_id] = self.streaks.get(device_id, 0) + 1
        else:
            self.streaks[device_id] = 0

        extreme = float(np.max(z_scores)) >= 5.0
        confirmed = is_anomaly and (self.streaks[device_id] >= self.min_consecutive or extreme)
        return {
            "device_id": device_id,
            "raw_anomaly": is_anomaly,
            "confirmed_threat": confirmed,
            "suppressed_fp": bool(is_anomaly and not confirmed),
            "top_driver": top_feature,
            "contributions": contributions,
        }


if __name__ == "__main__":
    xai = ExplainableSecurityAI(means=[25.0, 50.0, 90.0, 5.0], stds=[1.2, 3.0, 2.0, 0.3])
    print("Mild single glitch :", xai.explain("iot-01", [28.0, 53.0, 88.0, 4.8], True))
    print("Confirmed 2nd hit  :", xai.explain("iot-01", [29.0, 54.0, 87.0, 4.6], True))
    print("Extreme burst      :", xai.explain("iot-02", [79.0, 12.0, 15.0, 0.1], True))
