class PredictiveMaintenanceEngine:
    def predict_battery_health(self, readings_pct: list[float], sample_interval_hours: float = 1.0) -> dict:
        if len(readings_pct) < 2:
            return {"status": "INSUFFICIENT_DATA"}
        current = readings_pct[-1]
        drain_per_step = (readings_pct[0] - current) / (len(readings_pct) - 1)
        if drain_per_step <= 0:
            return {"battery_pct": current, "drain_per_hour": 0.0, "est_hours_left": None, "status": "HEALTHY"}
        drain_per_hour = drain_per_step / sample_interval_hours
        hours_left = current / drain_per_hour
        status = "CRITICAL" if hours_left < 24 else ("WARNING" if hours_left < 72 else "HEALTHY")
        return {
            "battery_pct": round(current, 1),
            "drain_per_hour": round(drain_per_hour, 3),
            "est_hours_left": round(hours_left, 1),
            "status": status,
        }

    def detect_sensor_failure(self, temp_readings: list[float]) -> dict:
        if len(temp_readings) < 4:
            return {"sensor_fault": False, "reason": "Insufficient history"}
        unique_vals = len(set(round(v, 3) for v in temp_readings[-4:]))
        if unique_vals == 1:
            return {"sensor_fault": True, "reason": "STUCK_SENSOR_FLATLINE"}
        if any(v < -40 or v > 125 for v in temp_readings[-4:]):
            return {"sensor_fault": True, "reason": "OUT_OF_RANGE_SPIKE"}
        return {"sensor_fault": False, "reason": "NORMAL"}


if __name__ == "__main__":
    pm = PredictiveMaintenanceEngine()
    print("Battery Health :", pm.predict_battery_health([95.0, 91.5, 88.0, 84.0], sample_interval_hours=1.0))
    print("Stuck Sensor   :", pm.detect_sensor_failure([24.5, 24.5, 24.5, 24.5]))
    print("Healthy Sensor :", pm.detect_sensor_failure([24.5, 24.8, 25.1, 24.9]))
