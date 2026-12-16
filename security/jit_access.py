import argparse
import json
import time
from datetime import datetime, timezone
from kubernetes import client, config

try:
    from audit_logger import record_security_event as append_audit_record
except ImportError:
    append_audit_record = None


def load_k8s():
    try:
        config.load_incluster_config()
    except config.ConfigException:
        config.load_kube_config()
    return client.CoreV1Api()


def log_event(event_type, payload):
    record = {
        "event": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **payload,
    }
    print(json.dumps(record), flush=True)
    if append_audit_record:
        append_audit_record(record.get("pod", "quarantine-test-01"), "LOW", 10, record["event"].upper(), str(record))


def grant_jit(v1, namespace, pod_name, target_segment, ttl_seconds):
    pod = v1.read_namespaced_pod(name=pod_name, namespace=namespace)
    labels = pod.metadata.labels or {}
    if labels.get("security-state") == "quarantined":
        raise RuntimeError(f"Denied: {pod_name} is currently quarantined")

    expires_at = int(time.time()) + ttl_seconds
    patch = {
        "metadata": {
            "labels": {
                "jit-access": "granted",
                "jit-target": target_segment,
                "jit-expires": str(expires_at),
            }
        }
    }
    v1.patch_namespaced_pod(name=pod_name, namespace=namespace, body=patch)
    log_event(
        "jit_access_granted",
        {
            "pod": pod_name,
            "namespace": namespace,
            "target_segment": target_segment,
            "ttl_seconds": ttl_seconds,
            "expires_at": expires_at,
        },
    )

    time.sleep(ttl_seconds)
    revoke_jit(v1, namespace, pod_name, reason="ttl_expired")


def revoke_jit(v1, namespace, pod_name, reason="manual_revoke"):
    patch = {
        "metadata": {
            "labels": {
                "jit-access": None,
                "jit-target": None,
                "jit-expires": None,
            }
        }
    }
    v1.patch_namespaced_pod(name=pod_name, namespace=namespace, body=patch)
    log_event(
        "jit_access_revoked",
        {"pod": pod_name, "namespace": namespace, "reason": reason},
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Zero Trust JIT Segment Access")
    parser.add_argument("--pod", default="quarantine-test")
    parser.add_argument("--namespace", default="seg-iot")
    parser.add_argument("--target", default="seg-maintenance")
    parser.add_argument("--ttl", type=int, default=30, help="Duration in seconds")
    parser.add_argument("--revoke", action="store_true")
    args = parser.parse_args()

    api = load_k8s()
    if args.revoke:
        revoke_jit(api, args.namespace, args.pod)
    else:
        grant_jit(api, args.namespace, args.pod, args.target, args.ttl)
