import json


class DynamicNetworkPolicyGenerator:
    def generate_quarantine_policy(self, device_label: str, namespace: str = "seg-iot") -> dict:
        """Deny all ingress and egress for a specific compromised device pod."""
        return {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": f"zt-quarantine-{device_label}",
                "namespace": namespace,
                "labels": {"managed-by": "zero-trust-engine", "policy-type": "quarantine"},
            },
            "spec": {
                "podSelector": {"matchLabels": {"app": device_label}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [],
                "egress": [],
            },
        }

    def generate_allow_policy(
        self,
        name: str,
        namespace: str,
        pod_label: str,
        allowed_from_ns: str,
        port: int = 8443,
        protocol: str = "TCP",
    ) -> dict:
        """Least-privilege ingress rule from one specific namespace and port."""
        return {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "labels": {"managed-by": "zero-trust-engine", "policy-type": "allow"},
            },
            "spec": {
                "podSelector": {"matchLabels": {"app": pod_label}},
                "policyTypes": ["Ingress"],
                "ingress": [
                    {
                        "from": [
                            {
                                "namespaceSelector": {
                                    "matchLabels": {"kubernetes.io/metadata.name": allowed_from_ns}
                                }
                            }
                        ],
                        "ports": [{"protocol": protocol, "port": port}],
                    }
                ],
            },
        }


if __name__ == "__main__":
    gen = DynamicNetworkPolicyGenerator()
    q = gen.generate_quarantine_policy("iot-device-01", "seg-iot")
    a = gen.generate_allow_policy("allow-iot-to-app", "seg-app", "api-server", "seg-iot", 8443)
    print("Quarantine Policy:\n", json.dumps(q, indent=2))
    print("\nAllow Policy:\n", json.dumps(a, indent=2))
