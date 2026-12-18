import tempfile
import unittest
from pathlib import Path

from iot.mqtt_bridge import parse_esp32_payload
from security.syslog_sink import SyslogSink
from security.threat_intel import Indicator, ThreatIntelStore


class GapClosuresTest(unittest.TestCase):
    def test_threat_intel_lookup_and_file_load(self):
        store = ThreatIntelStore([Indicator("ip", "10.99.0.5", "high", "lab")])
        self.assertIsNotNone(store.lookup("ip", "10.99.0.5"))
        with tempfile.TemporaryDirectory() as tmp:
            feed = Path(tmp) / "feed.json"
            feed.write_text('{"indicators":[{"kind":"device","value":"rogue-1","severity":"critical"}]}', encoding="utf-8")
            self.assertEqual(store.load_json_file(feed), 1)
            self.assertEqual(store.lookup("device", "rogue-1").severity, "critical")

    def test_syslog_fallback_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "events.log"
            sink = SyslogSink(host="127.0.0.1", port=9, fallback_path=log_file)
            sink.emit({"event": "quarantine", "device": "iot-sensor-001"}, severity=3)
            content = log_file.read_text(encoding="utf-8")
            self.assertIn("quarantine", content)

    def test_mqtt_esp32_parser(self):
        env = parse_esp32_payload("zt/esp32-node-2/telemetry", {"temperature_c": 31.2, "humidity_pct": 60.5, "rssi_dbm": -67})
        self.assertEqual(env.device_id, "esp32-node-2")
        self.assertEqual(env.rssi_dbm, -67)


if __name__ == "__main__":
    unittest.main()
