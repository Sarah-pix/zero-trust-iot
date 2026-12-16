import argparse
import json
from datetime import datetime, timezone
from kubernetes import client, config
from audit_logger import record_security_event


def load_k8s():
    try:
        config.load_incluster_config()
    except config.ConfigException:
        config.load_kube_config()
    return client.CoreV1Api()


def divert_to_shadow_honeypot(namespace: str, pod_name: str, enable: bool = True) -> dict:
    v1 = load_k8s()
    patch = {
        "metadata": {
            "labels": {
                "shadow-route": "honeypot-decoy" if enable else None,
                "deception-mode": "active" if enable else None,
            }
        }
    }
    v1.patch_namespaced_pod(name=pod_name, namespace=namespace, body=patch)
    state = "DIVERTED_TO_SHADOW_HONEYPOT" if enable else "RESTORED_PRODUCTION_ROUTE"
    result = {
        "event": "shadowkube_deception_routing",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "namespace": namespace,
        "pod": pod_name,
        "deception_active": enable,
        "status": state,
    }
    record_security_event(
        pod_name,
        "MEDIUM" if enable else "LOW",
        65 if enable else 5,
        state,
        f"Pod {pod_name} label shadow-route={'honeypot-decoy' if enable else 'removed'}",
    )
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Shadowkube Behavioral Honeypot Deception")
    p.add_argument("--namespace", default="seg-iot")
    p.add_argument("--pod", default="quarantine-test")
    p.add_argument("--clear", action="store_true")
    args = p.parse_args()
    print(json.dumps(divert_to_shadow_honeypot(args.namespace, args.pod, enable=not args.clear), indent=2))
