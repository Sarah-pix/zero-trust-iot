class PolicyConflictDetector:
    def detect_conflicts(self, policies: list[dict]) -> list[dict]:
        conflicts = []
        by_target: dict[tuple[str, str], list[dict]] = {}

        for p in policies:
            meta = p.get("metadata", {})
            ns = meta.get("namespace", "default")
            selector = str(sorted(p.get("spec", {}).get("podSelector", {}).get("matchLabels", {}).items()))
            by_target.setdefault((ns, selector), []).append(p)

        for (ns, selector), group in by_target.items():
            types = {g.get("metadata", {}).get("labels", {}).get("policy-type") for g in group}
            if "quarantine" in types and "allow" in types:
                conflicts.append({
                    "namespace": ns,
                    "selector": selector,
                    "severity": "HIGH",
                    "conflict": "QUARANTINE_VS_ALLOW",
                    "policies": [g["metadata"]["name"] for g in group],
                })
            elif len(group) > 1:
                conflicts.append({
                    "namespace": ns,
                    "selector": selector,
                    "severity": "LOW",
                    "conflict": "OVERLAPPING_POLICIES",
                    "policies": [g["metadata"]["name"] for g in group],
                })
        return conflicts


if __name__ == "__main__":
    from security.netpol_generator import DynamicNetworkPolicyGenerator

    gen = DynamicNetworkPolicyGenerator()
    sample = [
        gen.generate_quarantine_policy("iot-device-01", "seg-iot"),
        gen.generate_allow_policy("allow-iot-device-01", "seg-iot", "iot-device-01", "seg-security", 8443),
    ]
    det = PolicyConflictDetector()
    print("Detected conflicts:", det.detect_conflicts(sample))
