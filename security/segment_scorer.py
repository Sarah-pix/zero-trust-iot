from collections import defaultdict


class SegmentSecurityMonitor:
    def __init__(self, allowed_matrix: dict[str, set[str]]):
        self.allowed_matrix = allowed_matrix
        self.history: list[dict] = []
        self.violations: dict[str, int] = defaultdict(int)
        self.allowed_counts: dict[str, int] = defaultdict(int)

    def evaluate_flow(self, src_ns: str, dst_ns: str, port: int) -> dict:
        allowed_dsts = self.allowed_matrix.get(src_ns, set())
        permitted = (src_ns == dst_ns) or (dst_ns in allowed_dsts)

        event = {
            "src_ns": src_ns,
            "dst_ns": dst_ns,
            "port": port,
            "decision": "ALLOW" if permitted else "DENY",
            "reason": "Permitted intra/inter-segment flow" if permitted else "UNAUTHORIZED_CROSS_NS",
        }
        self.history.append(event)
        if permitted:
            self.allowed_counts[src_ns] += 1
        else:
            self.violations[src_ns] += 1
        return event

    def segment_scores(self) -> dict[str, dict]:
        segments = set(self.allowed_matrix.keys()) | set(self.violations.keys()) | set(self.allowed_counts.keys())
        out = {}
        for seg in sorted(segments):
            v = self.violations[seg]
            a = self.allowed_counts[seg]
            score = max(0.0, 100.0 - (v * 15.0))
            out[seg] = {
                "score": round(score, 1),
                "allowed_flows": a,
                "denied_violations": v,
                "status": "HEALTHY" if score >= 80 else ("DEGRADED" if score >= 50 else "CRITICAL"),
            }
        return out


if __name__ == "__main__":
    matrix = {
        "seg-iot": {"seg-app", "seg-security"},
        "seg-app": {"seg-security"},
        "seg-ot-scada": {"seg-security"},
        "seg-honeypot": set(),
    }
    mon = SegmentSecurityMonitor(matrix)
    print(mon.evaluate_flow("seg-iot", "seg-app", 8443))
    print(mon.evaluate_flow("seg-iot", "seg-ot-scada", 502))
    print(mon.evaluate_flow("seg-honeypot", "seg-app", 8080))
    print("\nSegment Scores:", mon.segment_scores())
