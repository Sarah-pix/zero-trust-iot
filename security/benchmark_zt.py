import csv, time, hmac, hashlib
from security.identity_verifier import DynamicIdentityVerifier

v = DynamicIdentityVerifier({"iot-sensor-001": b"bench-secret"})
body = b'{"temp": 24.1, "humidity": 55}'
sig = hmac.new(b"bench-secret", body, hashlib.sha256).hexdigest()

rows = []
for i in range(50):
    t0 = time.perf_counter()
    res = v.verify("iot-sensor-001", body, sig, time.time(), f"nonce-{i}")
    t1 = time.perf_counter()
    rows.append([i, res["status"], round((t1 - t0) * 1000, 4)])

with open("identity_verify_latency.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["run", "status", "latency_ms"])
    writer.writerows(rows)

avg_ms = sum(r[2] for r in rows) / len(rows)
print(f"50 runs complete. Average Dynamic Identity Verification latency: {avg_ms:.4f} ms")
