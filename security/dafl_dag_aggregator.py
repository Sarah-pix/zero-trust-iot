import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from audit_logger import record_security_event

DAG_PATH = Path(__file__).with_name("dafl_model_dag.json")


def submit_dag_update(node_id: str, temp_mean: float, temp_std: float):
    dag = json.loads(DAG_PATH.read_text()) if DAG_PATH.exists() else []
    tips = [v["vertex_id"] for v in dag[-2:]] if dag else ["GENESIS"]

    # Poisoning guard: reject extreme local weight manipulation
    poisoned = not (1.0 <= temp_mean <= 10.0 and 0.05 <= temp_std <= 3.0)
    if poisoned:
        record_security_event(node_id, "HIGH", 92, "DAFL_POISONED_UPDATE_REJECTED", f"mean={temp_mean}, std={temp_std}")
        return {"status": "REJECTED_POISONED_GRADIENT", "node_id": node_id, "parents": tips}

    payload = f"{node_id}:{temp_mean:.3f}:{temp_std:.3f}:{','.join(tips)}"
    vertex_id = hashlib.sha256(payload.encode()).hexdigest()[:16]
    vertex = {
        "vertex_id": vertex_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node_id": node_id,
        "parents": tips,
        "weights": {"temp_mean": temp_mean, "temp_std": temp_std},
    }
    dag.append(vertex)
    DAG_PATH.write_text(json.dumps(dag, indent=2))

    # Federated average across recent verified DAG vertices
    recent = dag[-5:]
    global_mean = round(sum(v["weights"]["temp_mean"] for v in recent) / len(recent), 3)
    record_security_event(node_id, "LOW", 5, "DAFL_DAG_VERTEX_APPENDED", f"vertex={vertex_id}")
    return {"status": "ACCEPTED_IN_DAG", "vertex": vertex, "global_federated_mean": global_mean}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Decentralized DAG Federated Learning (DAFL)")
    p.add_argument("--node", default="sensor-relay-01")
    p.add_argument("--mean", type=float, default=4.05)
    p.add_argument("--std", type=float, default=0.35)
    args = p.parse_args()
    print(json.dumps(submit_dag_update(args.node, args.mean, args.std), indent=2))
