import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from kubernetes import client, config

try:
    from audit_logger import record_security_event as append_audit_record
except ImportError:
    append_audit_record = None

POLICY_PATH = Path(__file__).with_name("abac_policies.json")
REGISTRY_PATH = Path(__file__).with_name("device_registry.json")


def load_k8s():
    try:
        config.load_incluster_config()
    except config.ConfigException:
        config.load_kube_config()
    return client.CoreV1Api()


def collect_attributes(v1, namespace, pod_name, device_id, risk_level):
    registry = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    device_meta = registry.get(device_id, {})

    pod = v1.read_namespaced_pod(name=pod_name, namespace=namespace)
    labels = pod.metadata.labels or {}

    return {
        "subject": {
            "device_id": device_id,
            "device_type": device_meta.get("device_type", "cold-chain-sensor"),
            "security_state": labels.get("security-state", "SAFE"),
            "jit_access": labels.get("jit-access", "none"),
            "rpl_trusted": json.loads(Path(__file__).with_name("rpl_topology_state.json").read_text())["nodes"].get(device_id, {}).get("trust_score", 1.0) >= 0.50 if Path(__file__).with_name("rpl_topology_state.json").exists() else True,
        },
        "env": {
            "risk_level": risk_level.upper(),
            "namespace": namespace,
        },
    }


def evaluate_abac(attrs, action, target_segment):
    policies = json.loads(POLICY_PATH.read_text(encoding="utf-8"))["policies"]

    # 1. Explicit DENY rules take highest Zero Trust priority
    for policy in policies:
        if policy.get("effect") == "DENY":
            any_of = policy["rules"].get("any_of", {})
            for key, disallowed_values in any_of.items():
                group, attr = key.split(".", 1)
                if attrs.get(group, {}).get(attr) in disallowed_values:
                    return False, policy["id"], f"Matched deny attribute {key}={attrs[group][attr]}"

    # 2. Evaluate matching ALLOW policies
    for policy in policies:
        if policy.get("effect", "ALLOW") != "ALLOW":
            continue
        if policy.get("action") != action or policy.get("target_segment") != target_segment:
            continue

        matched_all = True
        failed_reason = ""
        for key, allowed_values in policy["rules"].items():
            group, attr = key.split(".", 1)
            actual = attrs.get(group, {}).get(attr)
            if actual not in allowed_values:
                matched_all = False
                failed_reason = f"Attribute mismatch: {key} is '{actual}', expected {allowed_values}"
                break

        if matched_all:
            return True, policy["id"], "All subject and environment attributes satisfied"
        return False, policy["id"], failed_reason

    return False, "IMPLICIT_DENY", f"No matching ABAC policy for action={action}, target={target_segment}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Zero Trust ABAC Policy Decision Point")
    parser.add_argument("--pod", default="quarantine-test")
    parser.add_argument("--namespace", default="seg-iot")
    parser.add_argument("--device", default="quarantine-test-01")
    parser.add_argument("--action", default="CROSS_SEGMENT_ACCESS")
    parser.add_argument("--target", default="seg-maintenance")
    parser.add_argument("--risk", default="LOW", choices=["LOW", "MEDIUM", "HIGH"])
    args = parser.parse_args()

    api = load_k8s()
    attributes = collect_attributes(api, args.namespace, args.pod, args.device, args.risk)
    allowed, policy_id, reason = evaluate_abac(attributes, args.action, args.target)

    decision_record = {
        "event": "abac_policy_decision",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "decision": "ALLOW" if allowed else "DENY",
        "policy_id": policy_id,
        "action": args.action,
        "target_segment": args.target,
        "reason": reason,
        "attributes": attributes,
    }
    print(json.dumps(decision_record, indent=2))
    if append_audit_record:
        append_audit_record(decision_record["attributes"]["subject"]["device_id"], decision_record["attributes"]["env"]["risk_level"], 0 if decision_record["decision"]=="ALLOW" else 85, f"ABAC_{decision_record["decision"]}_{decision_record["policy_id"]}", decision_record["reason"])
