# Evaluation & Benchmark Results — `zero-trust-iot`

## Architecture
- **Cluster:** K3s microsegmentation mesh (`11` isolated namespaces, `43` active `NetworkPolicies`)
- **Verification:** `DynamicIdentityVerifier` (mTLS CN check, HMAC-SHA256, timestamp skew, nonce replay protection)
- **Audit Integrity:** SHA-256 hash-chained SQLite log (`security/audit_chain.py`)
- **Automated Tests:** `88 / 88` passing unit tests (`viva_check.sh`)

## Measured Performance
| Benchmark | Metric | Result |
| :--- | :--- | :--- |
| `security/benchmark_zt.py` (50 runs) | Avg Identity Verification Latency | **0.0112 ms** |
| `security/benchmark_load.py` (2,000 reqs) | Throughput | **88,535 req/s** |
| `security/benchmark_load.py` (2,000 reqs) | Tail Latency (`p50` / `p95` / `p99`) | **0.0093 / 0.0110 / 0.0369 ms** |
| `security/benchmark_load.py` (2,000 reqs) | Decisions (`VERIFIED` / `REPLAY` / `INVALID`) | **1,372 / 399 / 229** (`0` unclassified) |
| `security/benchmark_containment.py` (10 runs) | K3s Pod Isolation (`kubectl` CLI) | **1178.68 ms** avg |
| `security/benchmark_containment_api.py` (10 runs) | K3s Pod Isolation (Persistent Python API) | **28.69 ms** avg (**41.1× faster**) |
