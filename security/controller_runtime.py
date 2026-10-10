import json
import logging
import time

from kubernetes import client, config
from kubernetes.client.rest import ApiException

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)

NAMESPACE = "seg-iot"
POD_NAME = "quarantine-test"
EXPECTED_LABEL = "quarantine-test"
CHECK_INTERVAL_SECONDS = 30


def main():
    config.load_incluster_config()
    v1 = client.CoreV1Api()

    logging.info("Read-only Kubernetes controller started")

    while True:
        try:
            pod = v1.read_namespaced_pod(
                name=POD_NAME,
                namespace=NAMESPACE,
            )

            labels = pod.metadata.labels or {}
            ready = bool(
                pod.status.container_statuses
                and all(
                    status.ready
                    for status in pod.status.container_statuses
                )
            )

            result = {
                "namespace": NAMESPACE,
                "pod": pod.metadata.name,
                "phase": pod.status.phase,
                "ready": ready,
                "labels": labels,
                "target_valid": (
                    labels.get("app") == EXPECTED_LABEL
                    and pod.status.phase == "Running"
                    and ready
                ),
                "mode": "READ_ONLY",
                "kubernetes_changed": False,
            }

            logging.info(json.dumps(result))

        except ApiException as exc:
            logging.error(
                "Kubernetes API error: status=%s reason=%s",
                exc.status,
                exc.reason,
            )
        except Exception:
            logging.exception("Controller check failed")

        time.sleep(CHECK_INTERVAL_SECONDS)


if __name__ == "__main__":
    main()
