import math
import unittest

from monitor import assess_telemetry


def reading(temperature=25, humidity=54, battery=88):
    return {
        "temperature_c": temperature,
        "humidity_percent": humidity,
        "battery_percent": battery,
    }


class TelemetryAssessmentTests(unittest.TestCase):
    def test_normal_reading_is_low_risk(self):
        result = assess_telemetry(reading())
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "LOW")
        self.assertEqual(result["action"], "ACCEPT")
        self.assertEqual(result["reasons"], [])

    def test_high_temperature_triggers_alert(self):
        result = assess_telemetry(reading(temperature=99))
        self.assertEqual(result["risk_score"], 40)
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertEqual(result["action"], "ALERT")
        self.assertIn("temperature_out_of_range", result["reasons"])

    def test_low_battery_adds_ten_points(self):
        result = assess_telemetry(reading(battery=10))
        self.assertEqual(result["risk_score"], 10)
        self.assertEqual(result["risk_level"], "LOW")
        self.assertEqual(result["action"], "ACCEPT")
        self.assertIn("low_battery", result["reasons"])

    def test_out_of_range_humidity_triggers_alert(self):
        result = assess_telemetry(reading(humidity=120))
        self.assertEqual(result["risk_score"], 30)
        self.assertEqual(result["risk_level"], "MEDIUM")
        self.assertEqual(result["action"], "ALERT")
        self.assertIn("humidity_out_of_range", result["reasons"])

    def test_boolean_temperature_is_invalid(self):
        result = assess_telemetry(reading(temperature=True))
        self.assertEqual(result["risk_score"], 40)
        self.assertIn("invalid_temperature", result["reasons"])

    def test_nan_temperature_is_invalid(self):
        result = assess_telemetry(reading(temperature=math.nan))
        self.assertEqual(result["risk_score"], 40)
        self.assertIn("invalid_temperature", result["reasons"])

    def test_temperature_at_30_is_not_flagged(self):
        result = assess_telemetry(reading(temperature=30))
        self.assertNotIn("temperature_out_of_range", result["reasons"])
        self.assertEqual(result["risk_score"], 0)

    def test_temperature_above_30_triggers_alert(self):
        result = assess_telemetry(reading(temperature=30.1))
        self.assertIn("temperature_out_of_range", result["reasons"])
        self.assertEqual(result["risk_score"], 40)
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertEqual(result["action"], "ALERT")
if __name__ == "__main__":
    unittest.main()
