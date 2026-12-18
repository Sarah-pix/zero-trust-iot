import hashlib, hmac, time, statistics
from security.identity_verifier import DynamicIdentityVerifier

secret = b"load-bench-secret"
verifier = DynamicIdentityVerifier({"iot-sensor-001": secret}, max_skew_seconds=30)
body = b'{"temp":24.3,"humidity":52.1}'
valid_sig = hmac.new(secret, body, hashlib.sha256).hexdigest()

latencies_ms = []
counts = {"VERIFIED": 0, "REPLAY_DETECTED": 0, "INVALID_SIG": 0, "OTHER": 0}
total = 2000

t_start = time.perf_counter()
for i in range(total):
    ts = time.time()
    if i % 5 == 0 and i > 0:
        nonce, sig = f"nonce-{i-1}", valid_sig       # Replay attack
    elif i % 7 == 0:
        nonce, sig = f"nonce-{i}", "bad-hmac-sig"     # Forged packet
    else:
        nonce, sig = f"nonce-{i}", valid_sig          # Valid packet

    t0 = time.perf_counter()
    res = verifier.verify("iot-sensor-001", body, sig, ts, nonce)
    latencies_ms.append((time.perf_counter() - t0) * 1000)
    status = res["status"]
    counts[status if status in counts else "OTHER"] += 1

elapsed = time.perf_counter() - t_start
latencies_ms.sort()
p50 = latencies_ms[int(total * 0.50)]
p95 = latencies_ms[int(total * 0.95)]
p99 = latencies_ms[int(total * 0.99)]

print(f"Processed {total} packets in {elapsed:.4f}s ({total/elapsed:.0f} req/s)")
print(f"Latency p50: {p50:.4f} ms | p95: {p95:.4f} ms | p99: {p99:.4f} ms")
print(f"Decisions: {counts}")
