# K3s Stability Check

Date: 2026-10-13
Environment: K3s on Ubuntu WSL2

## API readiness
Three consecutive checks of `/readyz` returned `ok`.
- Check 1: 0.719 seconds
- Check 2: 0.395 seconds
- Check 3: 0.314 seconds

## Node
- Node: laptop-3nb66del
- Status: Ready
- K3s version: v1.36.5+k3s1

## Security and IoT workloads
At the time of verification:
- Security monitor: 1/1 Running
- Zero-Trust security monitor: 1/1 Running
- Zero-Trust event receiver: 1/1 Running
- IoT device: 1/1 Running
- IoT sensor simulator: 1/1 Running
- Quarantine controller: 1/1 Running

## Outstanding incident
Earlier logs showed:
- Slow SQL operation lasting 9.26 seconds
- Kubernetes API handler timeouts
- K3s fatal transaction error followed by automatic service restart
- Elevated CPU pressure

The underlying cause has not been confirmed. These successful readiness checks demonstrate current responsiveness, not long-term stability.

## Safety
The event receiver remains READ_ONLY.
Automatic quarantine remains disabled.
