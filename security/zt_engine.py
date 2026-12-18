import hashlib, hmac, json, time
import numpy as np
from security.identity_verifier import DynamicIdentityVerifier
from security.ai_anomaly import TelemetryAnomalyDetector
from security.audit_chain import TamperEvidentAuditLog


class UnifiedZeroTrustEngine:
    def __init__(self, device_secrets: dict[str, bytes], audit_db: str = "security/audit_chain.db"):
        self.verifier = DynamicIdentityVerifier(device_secrets, max_skew_seconds=30)
        self.ai = TelemetryAnomalyDetector(contamination=0.05)
        self.audit = TamperEvidentAuditLog(audit_db)
        self._train_default_baseline()

    def _train_default_baseline(self) -> None:
        rng = np.random.default_rng(42)
        baseline = np.column_stack([
            rng.normal(25.0, 1.2, 300),
            rng.normal(50.0, 3.0, 300),
            rng.normal(90.0, 2.0, 300),
            rng.normal(5.0, 0.3, 300),
        ]).tolist()
        self.ai.fit_baseline(baseline)

    def evaluate_packet(
        self,
        device_id: str,
        raw_body: bytes,
        signature: str,
        timestamp: float,
        nonce: str,
        temp_c: float,
        humidity: float,
        battery: float,
        interval_s: float,
    ) -> dict:
        t0 = time.perf_counter()

        # Tier 1: Cryptographic & Replay Verification
        id_res = self.verifier.verify(device_id, raw_body, signature, timestamp, nonce)
        if id_res["status"] != "VERIFIED":
            decision = {
                "device_id": device_id,
                "tier1_status": id_res["status"],
                "tier2_ai_anomaly": None,
                "final_risk": "HIGH",
                "action": "QUARANTINE",
                "reason": f"Tier-1 failed: {id_res['status']}",
                "total_ms": round((time.perf_counter() - t0) * 1000, 4),
            }
            decision["audit_hash"] = self.audit.append(decision)
            return decision

        # Tier 2: Behavioral Anomaly Detection (even if keys are valid)
        ai_res = self.ai.score(temp_c, humidity, battery, interval_s)
        final_risk = ai_res["suggested_risk"]
        action = "QUARANTINE" if final_risk == "HIGH" else ("ALERT" if final_risk == "MEDIUM" else "ACCEPT")

        decision = {
            "device_id": device_id,
            "tier1_status": "VERIFIED",
            "tier2_ai_anomaly": ai_res["is_anomaly"],
            "tier2_score": ai_res["anomaly_score"],
            "final_risk": final_risk,
            "action": action,
            "reason": "Behavioral AI anomaly detected on valid credentials" if ai_res["is_anomaly"] else "Clean",
            "total_ms": round((time.perf_counter() - t0) * 1000, 4),
        }
        decision["audit_hash"] = self.audit.append(decision)
        return decision


if __name__ == "__main__":
    secret = b"zt-engine-secret"
    engine = UnifiedZeroTrustEngine({"iot-sensor-001": secret}, audit_db=":memory:")
    body = json.dumps({"temp": 25.1}).encode()
    sig = hmac.new(secret, body, hashlib.sha256).hexdigest()
    now = time.time()

    print("1. Normal      :", engine.evaluate_packet("iot-sensor-001", body, sig, now, "n-1", 25.1, 49.8, 89.5, 5.0))
    print("2. Replay      :", engine.evaluate_packet("iot-sensor-001", body, sig, now, "n-1", 25.1, 49.8, 89.5, 5.0))
    print("3. Hijacked Key:", engine.evaluate_packet("iot-sensor-001", body, sig, now, "n-2", 79.0, 11.0, 15.0, 0.1))
    print("Audit intact   :", engine.audit.verify_integrity())
