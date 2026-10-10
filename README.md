# Zero Trust IoT Security Platform

A prototype for IoT security using Kubernetes, Docker, Python, network segmentation, telemetry monitoring, and risk-based security decisions.

## Project Status

This project is under development. Automatic quarantine, recovery, physical IoT enforcement, and private 5G integration are not yet fully validated.

## Architecture

1. IoT sensor simulator generates telemetry.
2. Telemetry receiver accepts and forwards sensor readings.
3. Security monitor evaluates telemetry and produces risk decisions.
4. Quarantine controller validates a test workload and operates in dry-run mode.
5. Kubernetes NetworkPolicies restrict workload communication.

## Technology Stack

- Ubuntu on WSL2
- Docker
- K3s and Kubernetes
- Python
- Kubernetes NetworkPolicy and RBAC
- Git and GitHub

## Repository Structure

- `iot/` — sensor simulator and telemetry receiver
- `security/` — security monitor, controller, device registry, and tests
- `kubernetes/` — deployments, services, network policies, and RBAC
- `docs/` — test results and documentation
- `cloud/` — cloud-related work
- `monitoring/` — monitoring-related work
- `security-monitor/` — security-monitor-related work

## Verified Tests

Five quarantine-controller unit tests have passed, covering high-risk alerts, low-risk events, rejection of the main IoT device, unknown device IDs, and unready targets.

The controller service account can read pods but cannot patch them. Dry-run tests report `kubernetes_changed: false`.

## Safety Limitations

- Automatic quarantine remains disabled.
- Live quarantine and recovery have not been fully tested.
- Physical IoT enforcement has not been fully tested.
- Private 5G integration has not been validated.
- Network-policy behavior requires connectivity testing.

This prototype is not intended for production use.

## Running Unit Tests

Run from the repository root:

```bash
python3 -m unittest discover -s security -p "test_*.py" -v
```

## Development Goals

- Verify end-to-end telemetry delivery.
- Test allowed and denied traffic between segments.
- Improve security-event logging and observability.
- Validate test-workload quarantine and recovery safely.
- Integrate physical IoT hardware.
- Document reproducible test results.
