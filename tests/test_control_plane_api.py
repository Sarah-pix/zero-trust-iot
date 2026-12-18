import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import HTTPServer

from dashboard.server_api import ZeroTrustAPIHandler


class ControlPlaneAPITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        HTTPServer.allow_reuse_address = True
        cls.server = HTTPServer(("127.0.0.1", 0), ZeroTrustAPIHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _req(self, path: str, method: str = "GET", role: str = "viewer", payload: dict | None = None):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"X-Role": role}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8")

    def test_ui_and_metrics(self):
        status, html = self._req("/")
        self.assertEqual(status, 200)
        self.assertIn("Zero Trust Private 5G", html)

        m_status, metrics = self._req("/metrics")
        self.assertEqual(m_status, 200)
        self.assertIn("zt_packets_verified_total", metrics)

    def test_rbac_enforcement_and_flow(self):
        denied_status, _ = self._req("/api/v1/simulate/flow", method="POST", role="viewer", payload={})
        self.assertEqual(denied_status, 403)

        reset_denied, _ = self._req("/api/v1/admin/reset", method="POST", role="viewer")
        self.assertEqual(reset_denied, 403)

        sim_status, sim_body = self._req(
            "/api/v1/simulate/flow",
            method="POST",
            role="operator",
            payload={"src_ns": "seg-iot", "dst_ns": "seg-ot-scada", "port": 502, "device_id": "iot-sensor-001"},
        )
        self.assertEqual(sim_status, 200)
        self.assertEqual(json.loads(sim_body)["decision"], "DENY")

        snap_status, snap_body = self._req("/api/v1/snapshot", role="admin")
        self.assertEqual(snap_status, 200)
        snap = json.loads(snap_body)
        self.assertIn("topology", snap)
        self.assertIn("heatmap", snap)

        csv_status, csv_body = self._req("/api/v1/reports/heatmap.csv", role="admin")
        self.assertEqual(csv_status, 200)
        self.assertIn("device_id,segment,trust_score,risk_bucket", csv_body)

        reset_status, _ = self._req("/api/v1/admin/reset", method="POST", role="admin")
        self.assertEqual(reset_status, 200)


if __name__ == "__main__":
    unittest.main()
