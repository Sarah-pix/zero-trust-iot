# Zero-Trust IoT Health Verification

Date: 2026-10-13
Environment: K3s on Ubuntu WSL2

## Health endpoint results

### Security monitor
Endpoint: http://127.0.0.1:8082/health
Method: Python urllib request executed inside the deployment container
Result:
{"status": "healthy"}

### Event receiver
Endpoint: http://127.0.0.1:8083/health
Method: Python urllib request executed inside the deployment container
Result:
{"status": "healthy", "mode": "READ_ONLY"}

## Event processing evidence

Recent event receiver logs show:
- Event processing completed successfully.
- Decision: NO_QUARANTINE
- Mode: READ_ONLY
- kubernetes_changed: false
- Health requests returned HTTP 200.

## Cluster status

At the time of verification:
- K3s node status: Ready
- Security monitor: 1/1 Running
- Event receiver: 1/1 Running
- Listed active IoT workloads: 1/1 Running

## Outstanding issue

K3s previously exited with status 1 after logging:
"Transaction commit failed: sql: transaction has already been committed or rolled back"

The underlying cause has not been established. Multiple system pods have historical restarts. Current health checks do not prove long-term cluster stability.

## Safety

The event receiver remains READ_ONLY.
No automatic quarantine action was enabled during these checks.
