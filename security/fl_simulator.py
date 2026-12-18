import numpy as np


class DAFLNode:
    def __init__(self, name: str, local_samples: list[float]):
        self.name = name
        self.data = np.array(local_samples, dtype=float)
        self.local_mean = float(np.mean(self.data))
        self.local_std = float(np.std(self.data))

    def get_update(self) -> dict:
        """Share ONLY statistical parameters—never raw telemetry."""
        return {"node": self.name, "n": len(self.data), "mean": self.local_mean, "std": self.local_std}


def aggregate_dafl(updates: list[dict], trust_weights: dict[str, float]) -> dict:
    weighted_sum = 0.0
    total_weight = 0.0
    for u in updates:
        w = u["n"] * trust_weights.get(u["node"], 1.0)
        weighted_sum += u["mean"] * w
        total_weight += w
    global_mean = weighted_sum / max(total_weight, 1e-6)
    return {
        "nodes_participated": [u["node"] for u in updates],
        "global_adaptive_mean": round(global_mean, 4),
        "raw_data_shared": False,
    }


if __name__ == "__main__":
    rng = np.random.default_rng(7)
    nodes = [
        DAFLNode("seg-iot", rng.normal(25.0, 1.0, 100).tolist()),
        DAFLNode("seg-5g-ue", rng.normal(25.4, 1.2, 120).tolist()),
        DAFLNode("seg-ot-scada", rng.normal(24.8, 0.8, 80).tolist()),
    ]
    trust_weights = {"seg-iot": 1.0, "seg-5g-ue": 0.9, "seg-ot-scada": 1.0}
    updates = [n.get_update() for n in nodes]
    print("Local Updates :", updates)
    print("DAFL Aggregate:", aggregate_dafl(updates, trust_weights))
