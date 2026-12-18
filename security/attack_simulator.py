import hashlib, hmac, json, time
from security.zt_engine import UnifiedZeroTrustEngine

secret = b"sim-secret"
engine = UnifiedZeroTrustEngine({"iot-sensor-001": secret}, audit_db=":memory:")
body = json.dumps({"temp": 25.0}).encode()
sig = hmac.new(secret, body, hashlib.sha256).hexdigest()

scenarios = [
    ("Normal", "iot-sensor-001", sig, "n-1", 25.0, 50.0, 90.0, 5.0, "ACCEPT"),
    ("Replay", "iot-sensor-001", sig, "n-1", 25.0, 50.0, 90.0, 5.0, "QUARANTINE"),
    ("Spoofed HMAC", "iot-sensor-001", "deadbeef", "n-2", 25.0, 50.0, 90.0, 5.0, "QUARANTINE"),
    ("Hijacked Key Burst", "iot-sensor-001", sig, "n-3", 82.0, 8.0, 10.0, 0.05, "QUARANTINE"),
]

passed = 0
for name, dev, s, nonce, t, h, b, iv, expected in scenarios:
    res = engine.evaluate_packet(dev, body, s, time.time(), nonce, t, h, b, iv)
    ok = res["action"] == expected
    passed += int(ok)
    print(f"[{ 'PASS' if ok else 'FAIL' }] {name:<20} -> action={res['action']:<10} latency={res['total_ms']} ms | {res['reason']}")

intact, count = engine.audit.verify_integrity()
print(f"\nScenarios Passed: {passed}/{len(scenarios)} | Audit Chain Intact: {intact} ({count} records)")
