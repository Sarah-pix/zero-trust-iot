import unittest
from unittest.mock import patch

from quarantine_controller import (
    SAFE_NAMESPACE,
    SAFE_SELECTOR,
    SAFE_TEST_DEVICE_ID,
    SAFE_WORKLOAD,
    evaluate_event,
)

REGISTRY = {
    SAFE_TEST_DEVICE_ID: {
        "namespace": SAFE_NAMESPACE,
        "workload": SAFE_WORKLOAD,
        "selector": SAFE_SELECTOR,
    }
}

TARGET = {
    "pod_name": "quarantine-test",
    "phase": "Running",
    "ready": True,
    "labels": {"app": "quarantine-test"},
}


class SecurityIntegrationTests(unittest.TestCase):
    @patch("quarantine_controller.get_target_pod", return_value=TARGET)
    def test_high_alert_plans_quarantine_without_changes(self, mock_target):
        event = {
            "device_id": SAFE_TEST_DEVICE_ID,
            "risk_level": "HIGH",
            "action": "ALERT",
        }

        decision = evaluate_event(event, REGISTRY)

        self.assertEqual(decision["decision"], "WOULD_QUARANTINE")
        self.assertEqual(
            decision["planned_label_change"],
            {"security-state": "quarantined"},
        )
        self.assertTrue(decision["dry_run"])
        self.assertFalse(decision["kubernetes_changed"])
        mock_target.assert_called_once_with(SAFE_NAMESPACE, SAFE_SELECTOR)

    @patch("quarantine_controller.get_target_pod", return_value=TARGET)
    def test_low_accept_does_not_plan_quarantine(self, mock_target):
        event = {
            "device_id": SAFE_TEST_DEVICE_ID,
            "risk_level": "LOW",
            "action": "ACCEPT",
        }

        decision = evaluate_event(event, REGISTRY)

        self.assertEqual(decision["decision"], "NO_QUARANTINE")
        self.assertIsNone(decision["planned_label_change"])
        self.assertTrue(decision["dry_run"])
        self.assertFalse(decision["kubernetes_changed"])
        mock_target.assert_called_once_with(SAFE_NAMESPACE, SAFE_SELECTOR)


if __name__ == "__main__":
    unittest.main(verbosity=2)
