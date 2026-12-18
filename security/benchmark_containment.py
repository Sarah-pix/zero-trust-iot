import csv, time, subprocess

POD = "quarantine-test"
NS = "seg-iot"
RUNS = 10
rows = []

for i in range(RUNS):
    t0 = time.perf_counter()
    subprocess.run(
        ["kubectl", "label", "pod", POD, "-n", NS, "security-state=quarantined", "--overwrite"],
        stdout=subprocess.DEVNULL, check=True,
    )
    t1 = time.perf_counter()
    ms = round((t1 - t0) * 1000, 2)
    rows.append([i, "quarantined", ms])
    subprocess.run(
        ["kubectl", "label", "pod", POD, "-n", NS, "security-state=normal", "--overwrite"],
        stdout=subprocess.DEVNULL, check=True,
    )

with open("containment_latency.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["run", "state", "latency_ms"])
    w.writerows(rows)

avg = sum(r[2] for r in rows) / len(rows)
print(f"{RUNS} runs complete. Avg K3s containment latency: {avg:.2f} ms")
