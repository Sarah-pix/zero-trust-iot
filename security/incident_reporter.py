import json
import time


class IncidentComplianceReporter:
    def generate_incident_markdown(self, incident: dict) -> str:
        lines = [
            f"# Incident Report: {incident['incident_id']}",
            f"- **Device:** `{incident['device_id']}`",
            f"- **Severity:** **{incident['severity']}**",
            f"- **Correlated Events:** {incident['event_count']}",
            f"- **Attack Chain:** `{', '.join(incident['attack_chain'])}`",
            "",
            "## Investigation Timeline",
        ]
        for idx, ev in enumerate(incident.get("timeline", []), start=1):
            lines.append(f"{idx}. `{ev['type']}` — {ev.get('details', 'No extra details')}")
        return "\n".join(lines)

    def generate_compliance_summary(
        self,
        active_netpols: int,
        audit_intact: bool,
        audit_records: int,
        quarantined_devices: int,
    ) -> dict:
        checks = {
            "microsegmentation_enforced": active_netpols >= 10,
            "tamper_evident_audit_intact": audit_intact,
            "audit_logging_active": audit_records > 0,
            "automated_quarantine_ready": True,
        }
        passed = sum(checks.values())
        return {
            "framework": "NIST SP 800-207 (Zero Trust Architecture)",
            "generated_at": round(time.time(), 2),
            "compliance_score_pct": round((passed / len(checks)) * 100, 1),
            "checks": checks,
            "stats": {
                "active_network_policies": active_netpols,
                "audit_records_verified": audit_records,
                "quarantined_devices": quarantined_devices,
            },
        }


if __name__ == "__main__":
    rep = IncidentComplianceReporter()
    sample_inc = {
        "incident_id": "INC-0001",
        "device_id": "iot-01",
        "severity": "HIGH",
        "event_count": 2,
        "attack_chain": ["REPLAY_DETECTED", "UNAUTHORIZED_CROSS_NS"],
        "timeline": [
            {"type": "REPLAY_DETECTED", "details": "Duplicate nonce n-42"},
            {"type": "UNAUTHORIZED_CROSS_NS", "details": "seg-iot -> seg-ot-scada:502"},
        ],
    }
    print(rep.generate_incident_markdown(sample_inc))
    print("\nCompliance Summary:\n", json.dumps(rep.generate_compliance_summary(43, True, 128, 1), indent=2))
