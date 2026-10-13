# Zero-Trust IoT Microsegmentation — Demo Guide

## 1. Objective
Demonstrate IoT workload segmentation, database access restrictions, and read-only security event processing in Kubernetes.

## 2. Safety requirements
- Keep the event receiver in READ_ONLY mode.
- Keep automatic quarantine disabled.
- Do not modify NetworkPolicies or firewall rules during the demo.
- Do not restart K3s or delete pods.
- Do not expose secrets, credentials, or event tokens.

## 3. Evidence files
- Final validation: evidence/final-validation/zero-trust-iot-final-validation-2026-10-13.md
- Database microsegmentation test: evidence/probe-diagnostics/database-microsegmentation-test-2026-10-13.md
- Database policy counter validation: evidence/probe-diagnostics/database-policy-counter-validation-2026-10-13.md

## 4. Recorded observations
- App server 10.42.0.12 to database 10.42.0.10 on TCP port 80 returned HTTP 200.
- IoT device 10.42.0.9 to database 10.42.0.10 was refused.
- Observed policy ipsets and counters were consistent with the intended database ingress segmentation.
- Packet-level attribution to a specific enforcement rule remains unconfirmed.
- The event receiver health endpoint reported READ_ONLY.
- Event logs reported NO_QUARANTINE and kubernetes_changed=false.
- The inspected quarantine-controller Role grants get and list on pods in the seg-iot namespace.
- Selected checks for pod and NetworkPolicy write permissions returned no.

## 5. Demo commands
Run these read-only inspection commands from a terminal with kubectl access:

- kubectl get nodes -o wide
- kubectl get pods -A -o wide
- kubectl -n seg-iot get role quarantine-controller -o yaml
- kubectl -n seg-iot get rolebinding quarantine-controller -o yaml

Check the event receiver health using:

kubectl -n seg-iot exec deployment/zero-trust-event-receiver -- python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8083/health', timeout=3).read().decode())"

Verify the health response reports READ_ONLY before presenting the event-processing result.

## 6. Limitations
- Prior restarts were observed for some workloads, including the event receiver, security monitor, metrics-server, and Traefik. Their causes were not established.
- The RBAC checks performed were limited and do not constitute a full cluster-wide permissions audit.
- The connectivity and counter observations are consistent with intended segmentation, but do not prove packet-level attribution to one specific rule.
- Automatic quarantine was not enabled during validation.

## 7. Suggested presentation summary
The recorded tests showed successful app-server access to the database and a refused direct connection from the IoT device. Policy ipsets and counters were consistent with the intended segmentation, although exact packet-level attribution remains unconfirmed. The event receiver reported READ_ONLY, and the inspected quarantine-controller Role provided read-only pod permissions. Automatic quarantine remained disabled.
