import time
import unittest

from security.trust_score import DynamicTrustScoreManager
from security.cert_lifecycle import CertificateLifecycleManager
from security.brute_force import BruteForceDetector
from security.netpol_generator import DynamicNetworkPolicyGenerator
from security.policy_conflict import PolicyConflictDetector
from security.segment_scorer import SegmentSecurityMonitor
from security.correlator import SecurityEventCorrelator
from security.incident_reporter import IncidentComplianceReporter
from security.metrics_exporter import ZeroTrustMetricsExporter
from security.xai_explainer import ExplainableSecurityAI
from security.predictive_iot import PredictiveMaintenanceEngine
from security.fl_simulator import DAFLNode, aggregate_dafl
from iot.device_registry import IoTDeviceRegistry
from iot.digital_twin import IoTDigitalTwin
from iot.ota_verifier import OTAFirmwareVerifier
from dashboard.api_extensions import RoleBasedAccessControl, DashboardDataAggregator


class AdvancedModulesTest(unittest.TestCase):
    def test_phase1_trust_cert_bruteforce(self):
        mgr = DynamicTrustScoreManager()
        res = mgr.record_event("iot-01", "REPLAY_DETECTED")
        self.assertLess(res["score"], 100.0)

        cm = CertificateLifecycleManager(warn_days=14)
        now = time.time()
        cm.register_cert("iot-01", "SN-1", now + 86400 * 30)
        cm.revoke("SN-1", "Compromised")
        self.assertFalse(cm.check("iot-01", now)["allowed"])

        bfd = BruteForceDetector(max_failures=2, window_seconds=30)
        self.assertFalse(bfd.record_failure("rogue")["brute_force_detected"])
        self.assertTrue(bfd.record_failure("rogue")["brute_force_detected"])

    def test_phase2_microsegmentation(self):
        gen = DynamicNetworkPolicyGenerator()
        q = gen.generate_quarantine_policy("iot-01", "seg-iot")
        a = gen.generate_allow_policy("allow-01", "seg-iot", "iot-01", "seg-app")
        conflicts = PolicyConflictDetector().detect_conflicts([q, a])
        self.assertEqual(conflicts[0]["conflict"], "QUARANTINE_VS_ALLOW")

        mon = SegmentSecurityMonitor({"seg-iot": {"seg-app"}})
        self.assertEqual(mon.evaluate_flow("seg-iot", "seg-ot-scada", 502)["decision"], "DENY")

    def test_phase3_forensics_metrics(self):
        corr = SecurityEventCorrelator()
        self.assertIsNone(corr.ingest("iot-01", "REPLAY_DETECTED"))
        inc = corr.ingest("iot-01", "UNAUTHORIZED_CROSS_NS")
        self.assertIsNotNone(inc)

        rep = IncidentComplianceReporter()
        summary = rep.generate_compliance_summary(43, True, 10, 1)
        self.assertEqual(summary["compliance_score_pct"], 100.0)

        exp = ZeroTrustMetricsExporter()
        exp.record("zt_packets_verified_total", 5, latency_ms=0.0112)
        self.assertIn("zt_packets_verified_total 5", exp.to_prometheus_text())

    def test_phase4_xai_predictive_dafl(self):
        xai = ExplainableSecurityAI([25.0, 50.0, 90.0, 5.0], [1.2, 3.0, 2.0, 0.3], min_consecutive=2)
        self.assertTrue(xai.explain("iot-01", [28.0, 52.0, 89.0, 4.9], True)["suppressed_fp"])
        self.assertTrue(xai.explain("iot-01", [28.0, 52.0, 89.0, 4.9], True)["confirmed_threat"])

        pm = PredictiveMaintenanceEngine()
        self.assertTrue(pm.detect_sensor_failure([24.0, 24.0, 24.0, 24.0])["sensor_fault"])

        agg = aggregate_dafl(
            [DAFLNode("n1", [25.0, 25.0]).get_update(), DAFLNode("n2", [26.0, 26.0]).get_update()],
            {"n1": 1.0, "n2": 1.0},
        )
        self.assertFalse(agg["raw_data_shared"])

    def test_phase5_iot_twin_ota(self):
        reg = IoTDeviceRegistry()
        reg.register("esp-01")
        self.assertEqual(reg.transition("esp-01", "ACTIVE")["state"], "ACTIVE")

        twin = IoTDigitalTwin("esp-01", expected_temp=25.0, expected_fw="1.2.0")
        self.assertFalse(twin.sync(35.0, 50.0, 80.0, "1.0.0")["in_sync"])

        ota = OTAFirmwareVerifier(b"key-123")
        fw = b"img"
        sig = ota.sign_firmware(fw)
        self.assertTrue(ota.verify_update("1.0.0", "1.2.0", fw, sig)["allowed"])
        self.assertFalse(ota.verify_update("1.2.0", "1.0.0", fw, sig)["allowed"])

    def test_phase6_rbac_dashboard(self):
        rbac = RoleBasedAccessControl()
        self.assertEqual(rbac.authorize("viewer", "quarantine")["status_code"], 403)
        self.assertEqual(rbac.authorize("admin", "revoke_cert")["status_code"], 200)

        agg = DashboardDataAggregator()
        heatmap = agg.build_risk_heatmap([{"device_id": "iot-01", "trust_score": 25.0}])
        self.assertEqual(heatmap[0]["risk_bucket"], "CRITICAL")
        self.assertIn("CRITICAL", agg.export_report_csv(heatmap))


if __name__ == "__main__":
    unittest.main()
