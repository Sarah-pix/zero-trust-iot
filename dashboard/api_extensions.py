import csv
import io
import time


class RoleBasedAccessControl:
    ROLES = {
        "viewer": {"read_metrics", "read_topology", "read_reports"},
        "operator": {"read_metrics", "read_topology", "read_reports", "quarantine", "simulate_attack"},
        "admin": {
            "read_metrics",
            "read_topology",
            "read_reports",
            "quarantine",
            "simulate_attack",
            "register_device",
            "revoke_cert",
            "manage_policies",
        },
    }

    def authorize(self, role: str, permission: str) -> dict:
        perms = self.ROLES.get(role, set())
        allowed = permission in perms
        return {
            "role": role,
            "permission": permission,
            "allowed": allowed,
            "status_code": 200 if allowed else 403,
        }


class DashboardDataAggregator:
    def __init__(self):
        self.notifications: list[dict] = []

    def push_notification(self, severity: str, title: str, device_id: str) -> dict:
        note = {
            "id": f"N-{len(self.notifications) + 1:04d}",
            "timestamp": round(time.time(), 2),
            "severity": severity,
            "title": title,
            "device_id": device_id,
        }
        self.notifications.append(note)
        return note

    def build_topology_json(self, allowed_matrix: dict[str, set[str]], segment_scores: dict[str, dict]) -> dict:
        nodes = [
            {
                "id": seg,
                "score": segment_scores.get(seg, {}).get("score", 100.0),
                "status": segment_scores.get(seg, {}).get("status", "HEALTHY"),
            }
            for seg in sorted(allowed_matrix.keys())
        ]
        edges = [
            {"source": src, "target": dst, "type": "ALLOW"}
            for src, dsts in allowed_matrix.items()
            for dst in sorted(dsts)
        ]
        return {"nodes": nodes, "edges": edges}

    def build_risk_heatmap(self, devices: list[dict]) -> list[dict]:
        """Returns bucketed risk levels for dashboard heatmap rendering."""
        return [
            {
                "device_id": d["device_id"],
                "segment": d.get("namespace", "seg-iot"),
                "trust_score": d.get("trust_score", 100.0),
                "risk_bucket": (
                    "CRITICAL" if d.get("trust_score", 100.0) < 40
                    else ("WARNING" if d.get("trust_score", 100.0) < 75 else "SAFE")
                ),
            }
            for d in devices
        ]

    def export_report_csv(self, rows: list[dict]) -> str:
        if not rows:
            return ""
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
        return buf.getvalue()


if __name__ == "__main__":
    rbac = RoleBasedAccessControl()
    print("Viewer quarantine :", rbac.authorize("viewer", "quarantine"))
    print("Admin revoke cert :", rbac.authorize("admin", "revoke_cert"))

    agg = DashboardDataAggregator()
    print("Notification      :", agg.push_notification("HIGH", "PUF Replay Blocked", "iot-01"))
    matrix = {"seg-iot": {"seg-app", "seg-security"}, "seg-app": {"seg-security"}}
    scores = {"seg-iot": {"score": 85.0, "status": "HEALTHY"}, "seg-app": {"score": 100.0, "status": "HEALTHY"}}
    print("Topology JSON     :", agg.build_topology_json(matrix, scores))

    devices = [
        {"device_id": "iot-01", "namespace": "seg-iot", "trust_score": 30.0},
        {"device_id": "iot-02", "namespace": "seg-iot", "trust_score": 92.0},
    ]
    heatmap = agg.build_risk_heatmap(devices)
    print("Risk Heatmap      :", heatmap)
    print("CSV Report:\n" + agg.export_report_csv(heatmap))
