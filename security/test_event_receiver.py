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


class EventReceiverAuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import threading
        from http.server import ThreadingHTTPServer
        from unittest.mock import patch
        import event_receiver

        cls.event_receiver = event_receiver
        cls.patch = patch
        cls.token_patch = patch.object(
            event_receiver, "EVENT_TOKEN", "test-token-for-unit-tests"
        )
        cls.token_patch.start()

        cls.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), event_receiver.EventHandler
        )
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True
        )
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)
        cls.token_patch.stop()

    def post_event(self, token=None):
        import json
        import urllib.error
        import urllib.request

        request = urllib.request.Request(
            self.base_url + "/event",
            data=json.dumps({
                "device_id": "quarantine-test-01",
                "risk_level": "HIGH",
                "action": "ALERT",
            }).encode("utf-8"),
            headers={
                **({"X-Event-Token": token} if token is not None else {}),
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def test_missing_token_is_rejected(self):
        status, body = self.post_event()
        self.assertEqual(status, 401)
        self.assertIn(b"unauthorized", body)

    def test_invalid_token_is_rejected(self):
        status, body = self.post_event("wrong-token")
        self.assertEqual(status, 401)
        self.assertIn(b"unauthorized", body)

    def test_valid_token_passes_authentication(self):
        from unittest.mock import patch

        with patch.object(
            self.event_receiver,
            "load_registry",
            return_value={},
        ):
            status, body = self.post_event("test-token-for-unit-tests")

        # An authenticated request proceeds to event validation.
        self.assertEqual(status, 400)
        self.assertNotIn(b"unauthorized", body)


class EventReceiverDisconnectTests(unittest.TestCase):
    def test_send_json_handles_broken_pipe(self):
        from unittest.mock import Mock
        import event_receiver

        handler = object.__new__(event_receiver.EventHandler)
        handler.send_response = Mock()
        handler.send_header = Mock()
        handler.end_headers = Mock()
        handler.wfile = Mock()
        handler.wfile.write.side_effect = BrokenPipeError(
            "client disconnected"
        )

        result = handler.send_json(200, {"status": "ok"})

        self.assertFalse(result)
        handler.send_response.assert_called_once_with(200)
        handler.end_headers.assert_called_once()
