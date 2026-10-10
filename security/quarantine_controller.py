
#!/usr/bin/env python3

import json
import subprocess
import sys
from pathlib import Path

REGISTRY_PATH = Path(__file__).with_name("device_registry.json")
SAFE_TEST_DEVICE_ID = "quarantine-test-01"
SAFE_NAMESPACE = "seg-iot"
SAFE_WORKLOAD = "quarantine-test"
SAFE_SELECTOR = {"app": "quarantine-test"}


def validate_target_pod(pod):
    """Validate a supplied Kubernetes Pod object without modifying it."""
    if not isinstance(pod, dict):
        raise ValueError("Pod data must be a JSON object")

    metadata = pod.get("metadata", {})
    labels = metadata.get("labels", {})
    status = pod.get("status", {})

    if metadata.get("name") != SAFE_WORKLOAD:
        raise ValueError("Unexpected target pod name")

    if labels.get("app") != "quarantine-test":
        raise ValueError("Target pod label validation failed")

    if labels.get("security-state") == "quarantined":
        raise ValueError("Target pod is already quarantined")

    if status.get("phase") != "Running":
        raise ValueError("Target pod is not Running")

    containers = status.get("containerStatuses", [])
    if not containers or not all(
        container.get("ready", False) for container in containers
    ):
        raise ValueError("Target pod is not fully ready")

    return {
        "pod_name": metadata["name"],
        "phase": status["phase"],
        "ready": True,
        "labels": labels,
    }


def get_target_pod(namespace, selector):
    """Read and validate exactly one ready test Pod using the local K3s CLI."""
    if namespace != SAFE_NAMESPACE:
        raise ValueError("Unexpected namespace")

    if selector != SAFE_SELECTOR:
        raise ValueError("Unexpected pod selector")

    selector_text = ",".join(
        f"{key}={value}" for key, value in selector.items()
    )

    result = subprocess.run(
        [
            "sudo", "k3s", "kubectl",
            "get", "pods",
            "-n", namespace,
            "-l", selector_text,
            "-o", "json",
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )

    pod_data = json.loads(result.stdout)
    if not isinstance(pod_data, dict):
        raise ValueError("Kubernetes returned invalid Pod data")

    pods = pod_data.get("items", [])
    if len(pods) != 1:
        raise ValueError(
            f"Expected exactly one target pod; found {len(pods)}"
        )

    return validate_target_pod(pods[0])


def build_decision(event, registry, target):
    """Validate the event and produce a read-only response decision."""
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object")

    if not isinstance(registry, dict):
        raise ValueError("Device registry must be a JSON object")

    device_id = event.get("device_id")
    if not isinstance(device_id, str) or not device_id.strip():
        raise ValueError("Missing or invalid device_id")

    device = registry.get(device_id)
    if device is None:
        raise ValueError("Unregistered device_id")

    if device_id != SAFE_TEST_DEVICE_ID:
        raise ValueError(
            "Quarantine testing is restricted to quarantine-test-01"
        )

    namespace = device.get("namespace")
    workload = device.get("workload")
    selector = device.get("selector")

    if namespace != SAFE_NAMESPACE:
        raise ValueError("Unexpected namespace")

    if workload != SAFE_WORKLOAD:
        raise ValueError("Unexpected workload")

    if selector != SAFE_SELECTOR:
        raise ValueError("Unexpected pod selector")

    risk_level = event.get("risk_level")
    action = event.get("action")

    if risk_level not in {"LOW", "MEDIUM", "HIGH"}:
        raise ValueError("Invalid risk_level")

    if action not in {"ACCEPT", "ALERT"}:
        raise ValueError("Invalid action")

    if (risk_level == "HIGH") != (action == "ALERT"):
        raise ValueError("Inconsistent assessment")

    quarantine = risk_level == "HIGH" and action == "ALERT"

    return {
        "device_id": device_id,
        "namespace": namespace,
        "workload": workload,
        "target_validation": target,
        "risk_level": risk_level,
        "monitor_action": action,
        "decision": (
            "WOULD_QUARANTINE" if quarantine else "NO_QUARANTINE"
        ),
        "planned_label_change": (
            {"security-state": "quarantined"} if quarantine else None
        ),
        "dry_run": True,
        "kubernetes_changed": False,
    }


def evaluate_event(event, registry):
    """Local CLI adapter: read Kubernetes state, then build a dry-run decision."""
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object")

    device_id = event.get("device_id")
    if not isinstance(device_id, str) or not device_id.strip():
        raise ValueError("Missing or invalid device_id")

    device = registry.get(device_id) if isinstance(registry, dict) else None
    if device is None:
        raise ValueError("Unregistered device_id")

    if device_id != SAFE_TEST_DEVICE_ID:
        raise ValueError(
            "Quarantine testing is restricted to quarantine-test-01"
        )

    namespace = device.get("namespace")
    selector = device.get("selector")
    target = get_target_pod(namespace, selector)

    return build_decision(event, registry, target)


def main():
    try:
        with REGISTRY_PATH.open(encoding="utf-8") as file:
            registry = json.load(file)

        if not isinstance(registry, dict):
            raise ValueError("Device registry must be a JSON object")

        event = json.load(sys.stdin)
        result = evaluate_event(event, registry)
        print(json.dumps(result, indent=2))

    except (
        ValueError,
        OSError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
        KeyError,
    ) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
