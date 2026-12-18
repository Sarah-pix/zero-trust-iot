import csv, time
from kubernetes import client, config

config.load_kube_config()
v1 = client.CoreV1Api()

POD = "quarantine-test"
NS = "seg-iot"
RUNS = 10
rows = []

for i in range(RUNS):
    t0 = time.perf_counter()
    v1.patch_namespaced_pod(
        name=POD,
        namespace=NS,
        body={"metadata": {"labels": {"security-state": "quarantined"}}},
    )
    t1 = time.perf_counter()
    ms = round((t1 - t0) * 1000, 2)
    rows.append([i, "quarantined_api", ms])

    v1.patch_namespaced_pod(
        name=POD,
        namespace=NS,
        body={"metadata": {"labels": {"security-state": "normal"}}},
    )

with open("containment_latency_api.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["run", "state", "latency_ms"])
    w.writerows(rows)

avg = sum(r[2] for r in rows) / len(rows)
print(f"{RUNS} runs complete. Avg K3s API containment latency: {avg:.2f} ms")
