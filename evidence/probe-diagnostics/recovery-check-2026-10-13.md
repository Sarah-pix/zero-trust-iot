# Event Receiver Recovery Check

Date: 2026-10-13
Environment: K3s on Ubuntu WSL2

## Current health
- Event receiver pod: 1/1 Running at time of check
- Local /health checks: 3/3 returned HTTP 200
- Reported mode: READ_ONLY
- Kubernetes node: Ready
- Recent receiver probe-failure query: no matching events returned

## Historical termination
- Last recorded container exit code: 137
- Termination reason: Error
- Finished at: 2026-10-13T03:59:53Z

Exit code 137 alone does not establish that the container was OOM-killed.
The exact termination cause remains unconfirmed.

## Safety
- Event receiver remains READ_ONLY.
- Automatic quarantine remains disabled.
- No cluster restart or pod deletion was performed for this check.

## Limitation
These observations describe the state at the time of verification.
They do not establish long-term stability or resolve the earlier K3s
transaction failure.
