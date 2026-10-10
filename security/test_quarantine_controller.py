import unittest
from unittest.mock import patch

import quarantine_controller as controller


class QuarantineControllerTests(unittest.TestCase):
    def setUp(self):
        self.registry = {
            "quarantine-test-01": {
                "namespace": "seg-iot",
                "workload": "quarantine-test",
                "selector": {"app": "quarantine-test"},
            },
            "iot-test-01": {
                "namespace": "seg-iot",
                "workload": "iot-device",
                "selector": {"app": "iot-device"},
            },
        }

        self.ready_pod = {
            "pod_name": "quarantine-test",
            "phase": "Running",
            "ready": True,
            "labels": {"app": "quarantine-test"},
        }

    @patch.object(controller, "get_target_pod")
    def test_high_alert_plans_quarantine(self, mock_target):
        mock_target.return_value = self.ready_pod
        event = {
            "device_id": "quarantine-test-01",
            "risk_level": "HIGH",
            "action": "ALERT",
        }

        result = controller.evaluate_event(event, self.registry)

        self.assertEqual(result["decision"], "WOULD_QUARANTINE")
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["kubernetes_changed"])

    def test_main_device_is_rejected(self):
        event = {
            "device_id": "iot-test-01",
            "risk_level": "HIGH",
            "action": "ALERT",
        }

        with self.assertRaisesRegex(ValueError, "restricted"):
            controller.evaluate_event(event, self.registry)

    def test_unknown_device_is_rejected(self):
        event = {
            "device_id": "unknown-device",
            "risk_level": "HIGH",
            "action": "ALERT",
        }

        with self.assertRaisesRegex(ValueError, "Unregistered"):
            controller.evaluate_event(event, self.registry)

    @patch.object(controller, "get_target_pod")
    def test_unready_target_is_rejected(self, mock_target):
        mock_target.side_effect = ValueError("Target pod is not Running")
        event = {
            "device_id": "quarantine-test-01",
            "risk_level": "HIGH",
            "action": "ALERT",
        }

        with self.assertRaisesRegex(ValueError, "not Running"):
            controller.evaluate_event(event, self.registry)

    @patch.object(controller, "get_target_pod")
    def test_low_risk_does_not_plan_quarantine(self, mock_target):
        mock_target.return_value = self.ready_pod
        event = {
            "device_id": "quarantine-test-01",
            "risk_level": "LOW",
            "action": "ACCEPT",
        }

        result = controller.evaluate_event(event, self.registry)

        self.assertEqual(result["decision"], "NO_QUARANTINE")
        self.assertIsNone(result["planned_label_change"])
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["kubernetes_changed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
