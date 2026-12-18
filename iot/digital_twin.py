import time


class IoTDigitalTwin:
    def __init__(self, device_id: str, expected_temp: float = 25.0, expected_fw: str = "1.0.0"):
        self.device_id = device_id
        self.desired = {"temperature_c": expected_temp, "firmware_version": expected_fw}
        self.reported = {}
        self.last_sync = None

    def sync(self, temp_c: float, humidity: float, battery: float, fw_version: str) -> dict:
        self.reported = {
            "temperature_c": temp_c,
            "humidity_percent": humidity,
            "battery_percent": battery,
            "firmware_version": fw_version,
        }
        self.last_sync = round(time.time(), 2)
        temp_drift = abs(temp_c - self.desired["temperature_c"])
        fw_mismatch = fw_version != self.desired["firmware_version"]
        in_sync = (temp_drift <= 5.0) and not fw_mismatch
        return {
            "device_id": self.device_id,
            "in_sync": in_sync,
            "temp_drift_c": round(temp_drift, 2),
            "firmware_mismatch": fw_mismatch,
            "last_sync": self.last_sync,
        }


if __name__ == "__main__":
    twin = IoTDigitalTwin("esp32-lab-01", expected_temp=25.0, expected_fw="1.2.0")
    print("Healthy sync :", twin.sync(25.8, 49.0, 91.0, "1.2.0"))
    print("Drift/Old FW :", twin.sync(34.5, 48.0, 88.0, "1.0.0"))
