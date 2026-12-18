import time


class ZeroTrustMetricsExporter:
    def __init__(self):
        self.counters = {
            "zt_packets_verified_total": 0,
            "zt_replay_blocked_total": 0,
            "zt_ai_anomalies_total": 0,
            "zt_quarantines_triggered_total": 0,
        }
        self.last_latency_ms = 0.0

    def record(self, metric: str, value: int = 1, latency_ms: float | None = None) -> None:
        if metric in self.counters:
            self.counters[metric] += value
        if latency_ms is not None:
            self.last_latency_ms = latency_ms

    def to_prometheus_text(self) -> str:
        lines = [
            "# HELP zt_packets_verified_total Total verified IoT telemetry packets",
            "# TYPE zt_packets_verified_total counter",
        ]
        for k, v in self.counters.items():
            lines.append(f"{k} {v}")
        lines.extend([
            "# HELP zt_last_verify_latency_ms Last verification latency in milliseconds",
            "# TYPE zt_last_verify_latency_ms gauge",
            f"zt_last_verify_latency_ms {self.last_latency_ms:.4f}",
        ])
        return "\n".join(lines) + "\n"

    def to_syslog(self, severity: str, device_id: str, message: str) -> str:
        sev_map = {"INFO": 134, "WARN": 132, "CRIT": 130}
        pri = sev_map.get(severity.upper(), 134)
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        return f"<{pri}>1 {ts} zero-trust-iot engine - {device_id} - {message}"


if __name__ == "__main__":
    exp = ZeroTrustMetricsExporter()
    exp.record("zt_packets_verified_total", 12, latency_ms=0.0112)
    exp.record("zt_replay_blocked_total", 2)
    exp.record("zt_quarantines_triggered_total", 1)
    print(exp.to_prometheus_text())
    print("Syslog:", exp.to_syslog("CRIT", "iot-01", "Quarantined after replay + cross-ns probe"))
