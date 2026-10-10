import unittest
from types import SimpleNamespace

from event_receiver import (
    SAFE_NAMESPACE,
    SAFE_SELECTOR,
    SAFE_TEST_DEVICE_ID,
    SAFE_WORKLOAD,
    load_registry,
    make_decision,
    read_and_validate_target,
    validate_event,
)


class EventReceiverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = load_registry()

    def valid_event(self):
        return {
            "device_id": SAFE_TEST_DEVICE_ID,
            "risk_level": "HIGH",
            "action": "ALERT",
        }

    def test_registered_high_alert_is_valid(self):
        result = validate_event(self.valid_event(), self.registry)
        self.assertEqual(
            result,
            (SAFE_TEST_DEVICE_ID, "HIGH", "ALERT"),
        )

    def test_unknown_device_is_rejected(self):
        event = self.valid_event()
        event["device_id"] = "unknown-device"
        with self.assertRaises(ValueError):
            validate_event(event, self.registry)

    def test_inconsistent_risk_and_action_are_rejected(self):
        event = self.valid_event()
        event["risk_level"] = "LOW"
        with self.assertRaises(ValueError):
            validate_event(event, self.registry)

    def test_invalid_risk_level_is_rejected(self):
        event = self.valid_event()
        event["risk_level"] = "CRITICAL"
        with self.assertRaises(ValueError):
            validate_event(event, self.registry)

    def test_non_object_event_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_event([], self.registry)

    def test_high_alert_only_recommends_quarantine(self):
        result = make_decision(
            self.valid_event(),
            SAFE_TEST_DEVICE_ID,
            "HIGH",
            "ALERT",
            {"pod_name": SAFE_WORKLOAD},
        )
        self.assertEqual(result["decision"], "WOULD_QUARANTINE")
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["kubernetes_changed"])
        self.assertEqual(result["mode"], "READ_ONLY")

    def test_target_must_be_running_and_ready(self):
        pod = SimpleNamespace(
            metadata=SimpleNamespace(
                name=SAFE_WORKLOAD,
                labels=dict(SAFE_SELECTOR),
            ),
            status=SimpleNamespace(
                phase="Pending",
                container_statuses=[SimpleNamespace(ready=False)],
            ),
        )
        api = SimpleNamespace(
            list_namespaced_pod=lambda **kwargs:
                SimpleNamespace(items=[pod])
        )
        with self.assertRaises(ValueError):
            read_and_validate_target(api)


if __name__ == "__main__":
    unittest.main()
