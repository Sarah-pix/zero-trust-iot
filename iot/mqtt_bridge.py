"""Adapter translating ESP32/MQTT telemetry JSON into control-plane payloads."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class TelemetryEnvelope:
    device_id: str
    namespace: str
    temperature_c: float
    humidity_pct: float
    battery_pct: float | None = None
    rssi_dbm: int | None = None
    nonce: str | None = None


def parse_esp32_payload(topic: str, payload: dict[str, Any]) -> TelemetryEnvelope:
    parts = [p for p in topic.split("/") if p]
    device_id = str(payload.get("device_id") or (parts[-2] if len(parts) >= 2 else "esp32-unknown"))
    namespace = str(payload.get("namespace") or "seg-iot")
    return TelemetryEnvelope(
        device_id=device_id,
        namespace=namespace,
        temperature_c=float(payload["temperature_c"]),
        humidity_pct=float(payload["humidity_pct"]),
        battery_pct=float(payload["battery_pct"]) if "battery_pct" in payload and payload["battery_pct"] is not None else None,
        rssi_dbm=int(payload["rssi_dbm"]) if "rssi_dbm" in payload and payload["rssi_dbm"] is not None else None,
        nonce=str(payload["nonce"]) if payload.get("nonce") else None,
    )
