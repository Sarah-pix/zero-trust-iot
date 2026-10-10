import json
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONTROLLER = PROJECT_ROOT / "security" / "quarantine_controller.py"


def run_controller(assessment):
    event = {
        "device_id": "quarantine-test-01",
        "risk_level": assessment["risk_level"],
        "action": assessment["action"],
    }

    return subprocess.run(
        [sys.executable, str(CONTROLLER), "--dry-run"],
        input=json.dumps(event),
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
        timeout=10,
    )


class SecurityIntegrationTests(unittest.TestCase):
    def test_high_alert_plans_quarantine_without_changes(self):
        assessment = {
            "risk_score": 40,
            "risk_level": "HIGH",
            "reasons": ["temperature_out_of_range"],
            "action": "ALERT",
        }

        result = run_controller(assessment)
        self.assertEqual(result.returncode, 0, result.stderr)

        decision = json.loads(result.stdout)
        self.assertEqual(decision["decision"], "WOULD_QUARANTINE")
        self.assertTrue(decision["dry_run"])
        self.assertFalse(decision["kubernetes_changed"])

    def test_low_accept_does_not_plan_quarantine(self):
        assessment = {
            "risk_score": 0,
            "risk_level": "LOW",
            "reasons": [],
            "action": "ACCEPT",
        }

        result = run_controller(assessment)
        self.assertEqual(result.returncode, 0, result.stderr)

        decision = json.loads(result.stdout)
        self.assertEqual(decision["decision"], "NO_QUARANTINE")
        self.assertIsNone(decision["planned_label_change"])
        self.assertTrue(decision["dry_run"])
        self.assertFalse(decision["kubernetes_changed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
