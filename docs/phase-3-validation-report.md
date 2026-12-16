# Phase 3 — Validation and Test Report

**Project:** Zero Trust IoT Security with Kubernetes  
**Environment:** Single-node K3s on WSL2  
**Status:** Core validation evidence recorded; limitations documented

## 1. Kubernetes Health

Recorded checks:
- K3s service was active.
- Kubernetes node was Ready.
- Kubernetes API readiness endpoint returned `ok`.

## 2. Security Monitor Tests

Recorded test results:
- `security/test_monitor.py`: 8 tests passed.
- `security/`: 83 tests passed.
- Temperature threshold tests covered 30°C and 30.1°C.
- A temperature of 30.1°C produced a HIGH ALERT with a risk score of 40 and reason `temperature_out_of_range`.

## 3. Telemetry and Event Delivery

The recorded end-to-end dry run demonstrated:
- High-risk telemetry was evaluated by the security monitor.
- The event was forwarded to the event receiver.
- The receiver returned HTTP 200.
- The quarantine controller returned `WOULD_QUARANTINE` in dry-run mode.

## 4. Quarantine Safety

The recorded dry-run checks demonstrated:
- A high-risk event produced `WOULD_QUARANTINE`.
- A low-risk event produced `NO_QUARANTINE`.
- The target workload was checked before a quarantine decision.
- Dry-run mode reported `kubernetes_changed=false`.
- The quarantine controller's service account was restricted to reading pods and was not permitted to patch them.
- Automatic live quarantine remained disabled.

These results validate decision logic and dry-run behavior; they do not demonstrate automatic live quarantine.

## 5. Database Microsegmentation

The recorded configuration included:
- An ingress default-deny NetworkPolicy in `seg-db`.
- An allow policy for TCP port 80 from the designated application workload in `seg-app`.
- A successful HTTP response from the database-isolation test workload when accessed by the permitted application workload.
- A failed connection from the web workload in `seg-web`.

The failed connection is consistent with the intended restriction, but a connection failure alone does not conclusively prove that the NetworkPolicy caused it.

**Important:** The workload named `database` uses NGINX. It is a database-isolation test workload, not a running database engine.

## 6. Monitor Network Isolation

Previously recorded controlled testing showed:
- An unauthorized application-to-monitor connection failed.
- The monitor-ingress NFLOG counter increased during the isolated test.
- The authorized telemetry-to-monitor path was recorded as successful.
- The monitor-to-event-receiver health path was recorded as successful.

The counter increase supports the isolation finding, but does not independently identify the source of every counted packet.

## 7. Dashboard and Monitoring

The project includes a dashboard at `monitoring/dashboard/` and an API endpoint at `/api/snapshot`.

Use the dashboard and its current telemetry to demonstrate monitoring during the presentation. Confirm the services are running before the demonstration.

## 8. Scope and Limitations

- Testing was performed in a single-node K3s lab.
- No physical IoT hardware integration has been demonstrated.
- Automatic live quarantine was not enabled.
- Quarantine decisions were validated in dry-run mode.
- Network connectivity failures must not be treated as conclusive proof of policy enforcement without supporting evidence.
- The database-isolation workload is NGINX rather than an actual database engine.

## 9. Conclusion

The recorded evidence supports the security-monitor unit tests, telemetry and event-delivery checks, dry-run quarantine decisions, read-only quarantine permissions, and configured workload-isolation tests.

Claims about live quarantine, physical IoT isolation, or complete enforcement across every network path are outside the demonstrated scope.
