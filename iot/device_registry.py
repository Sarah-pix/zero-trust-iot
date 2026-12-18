import time


class IoTDeviceRegistry:
    VALID_STATES = {"PROVISIONED", "ACTIVE", "QUARANTINED", "DECOMMISSIONED"}

    def __init__(self):
        self.devices: dict[str, dict] = {}

    def register(
        self,
        device_id: str,
        device_type: str = "ESP32-S3",
        namespace: str = "seg-iot",
        firmware_version: str = "1.0.0",
        location: str | None = None,
    ) -> dict:
        record = {
            "device_id": device_id,
            "device_type": device_type,
            "namespace": namespace,
            "firmware_version": firmware_version,
            "location": location or "Unassigned",
            "state": "PROVISIONED",
            "registered_at": round(time.time(), 2),
        }
        self.devices[device_id] = record
        return record

    def transition(self, device_id: str, new_state: str) -> dict:
        if new_state not in self.VALID_STATES:
            raise ValueError(f"Invalid state: {new_state}")
        if device_id not in self.devices:
            raise KeyError(f"Unknown device: {device_id}")
        self.devices[device_id]["state"] = new_state
        self.devices[device_id]["updated_at"] = round(time.time(), 2)
        return self.devices[device_id]


if __name__ == "__main__":
    reg = IoTDeviceRegistry()
    print("Registered:", reg.register("esp32-lab-01", location="Lab-A / Rack-2"))
    print("Activated :", reg.transition("esp32-lab-01", "ACTIVE"))
    print("Isolated  :", reg.transition("esp32-lab-01", "QUARANTINED"))
