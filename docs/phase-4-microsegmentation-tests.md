# Phase 4 — Microsegmentation Test Record

**Project:** Zero Trust IoT Security with Kubernetes  
**Environment:** Single-node K3s on WSL2  
**Scope:** Database-workload ingress restrictions  
**Safety:** Read-only verification; no NetworkPolicies modified

## 1. Objective

Document reproducible connectivity tests for the database-isolation
workload in `seg-db`. Verify the intended permitted application path
and investigate the restricted web-server path.

## 2. Installed Policy

Policy: `allow-app-to-database`  
Namespace: `seg-db`

The recorded policy configuration specifies:

- Target pods: `app=database`
- Source namespace: `seg-app`
- Source pods: `app=app-server`
- Permitted protocol and port: TCP 80
- Policy direction: Ingress

The separate `db-default-deny` policy is also present.

## 3. Test A — Permitted Application Path

Command:

    kubectl exec -n seg-app deploy/app-server -- \
      wget -T 3 -qO- -S http://database.seg-db.svc.cluster.local 2>&1

Expected result: HTTP success from the database-isolation workload.

Previously recorded observation: HTTP `200 OK` and NGINX welcome HTML.

## 4. Test B — Restricted Web Path

Command:

    kubectl exec -n seg-web deploy/web-server -- \
      wget -T 3 -qO- -S http://database.seg-db.svc.cluster.local 2>&1

Expected result: The web workload should not receive an allowed
application response through this restricted path.

Previously recorded observation: Connection refused.

A connection failure alone does not prove that a NetworkPolicy caused it.

## 5. Verify Current Policy Configuration

Commands:

    kubectl get networkpolicy -n seg-db
    kubectl get networkpolicy -n seg-db allow-app-to-database -o yaml
    kubectl get networkpolicy -n seg-db db-default-deny -o yaml

These commands inspect installed policies without modifying them.

## 6. Workload Identity

The workload named `database` uses NGINX. It is a database-isolation
test workload, not an actual database engine.

## 7. Safety and Scope

- No NetworkPolicies are changed by the documented checks.
- Automatic quarantine remains disabled.
- The quarantine controller remains read-only.
- Tests cover the specified workloads and paths, not every possible
  network path.
- Historical observations are distinguished from new retest results.

## 8. Retest Results

| Test | Expected result | Previously observed result |
|---|---|---|
| App server to database workload | HTTP success | HTTP 200 OK |
| Web server to database workload | Restricted path | Connection refused |
| Policy configuration inspection | Policies present | Inspected; see Section 11 |

## 9. Conclusion

This record documents the intended database-workload microsegmentation
rule and provides commands for reproducing connectivity checks.
Observed connectivity should be evaluated alongside policy configuration
and enforcement evidence before attributing a failure to a NetworkPolicy.


## 10. Fresh Connectivity Retest — 2026-10-28

### Test A: Application server to database-isolation workload

Command:

    kubectl exec -n seg-app deploy/app-server -- \
      wget -T 3 -qO- -S http://database.seg-db.svc.cluster.local 2>&1

Observed result:
- HTTP `200 OK`
- Server header: `nginx/1.31.6`
- NGINX welcome page returned
- Result: PASS for application-path connectivity

### Test B: Web server to database-isolation workload

Command:

    kubectl exec -n seg-web deploy/web-server -- \
      wget -T 3 -qO- -S http://database.seg-db.svc.cluster.local 2>&1

Observed result:
- Connection to `10.43.115.253` was refused
- `wget` exited with code 1
- Result: connection failure observed; policy attribution remains unconfirmed

### Interpretation

The application workload successfully reached the database-isolation
workload, while the web workload's connection attempt failed. These
observations are consistent with the intended segmentation design.
The failed connection alone does not establish which network mechanism
caused the refusal. Further enforcement evidence is needed before
claiming conclusive policy-based blocking.

The destination workload is NGINX, not a database engine.
No NetworkPolicies were changed during these tests.

## 11. Installed Database Default-Deny Policy — 2026-10-28

Policy: `db-default-deny`
Namespace: `seg-db`

Observed configuration:

- `podSelector: {}` selects all pods in `seg-db`.
- `policyTypes: [Ingress]` applies ingress isolation.
- No ingress allow rules are specified in this policy.

Interpretation:

This policy provides an ingress default-deny baseline for selected
database-namespace pods. The separate `allow-app-to-database` policy
defines the intended application-server exception on TCP port 80.

NetworkPolicies are additive. The effective result depends on all
applicable policies and actual network enforcement. The policy
configuration alone does not prove that a particular failed connection
was blocked by this policy.

No NetworkPolicies were modified during validation.

## 12. Security Test Suite Retest — 2026-10-28

Command:

    .venv/bin/python -m pytest security/ -q

Observed result:
- 83 tests passed
- Runtime: 2.61 seconds
- Exit status: success

This confirms the security test suite passed during this retest.
It does not by itself prove NetworkPolicy enforcement or live quarantine.

## 13. Security-Monitor Network Policy Evidence — 2026-10-28

Source evidence:
- `evidence/network-policy/README.md`
- `evidence/network-policy/snapshot.txt`

### Monitor ingress

The installed policy `allow-telemetry-to-security-monitor` selects
`zero-trust-security-monitor` pods in `seg-security` and permits TCP
port 8082 ingress from `telemetry-receiver` pods in `seg-app`.

The snapshot contains installed K3s network-policy chain rules
associated with this policy.

### Monitor-to-event-receiver egress

The policy `monitor-to-event-receiver-egress` permits TCP port 8083
egress from the selected security-monitor pods to
`zero-trust-event-receiver` pods in `seg-iot`.

### Recorded health checks

- The telemetry receiver reached the monitor health endpoint, which
  returned `{"status":"healthy"}`.
- The monitor reached the event receiver health endpoint, which
  returned `{"status":"healthy","mode":"READ_ONLY"}`.

### Unauthorized connection observation

An earlier app-server-to-monitor request failed with curl exit code 7
and HTTP 000. This establishes a connection failure, but does not by
itself prove that NetworkPolicy caused that specific failure.

The recorded firewall counters are cumulative and cannot be attributed
to an individual test unless measured around that test.

### Safety and scope

Automatic quarantine remained disabled during these checks. The
evidence supports the recorded policy configuration and health checks,
but does not prove enforcement for every possible network path.

## 14. Final Database Connectivity Retest — 2026-10-28

### Permitted application-to-database path

The application server in namespace `seg-app` was tested against
`http://database.seg-db.svc.cluster.local` using `wget`.

Observed result:
- HTTP status: `200 OK`
- Server response: `nginx/1.31.6`
- Database service endpoint: `10.42.0.122:80`
- Database workload pod: Running and Ready

Result: **PASS for application-to-database connectivity.**

This confirms that the tested application path successfully reached
the database-isolation test workload. The workload serves the default
NGINX welcome page; it is not a database engine.

### Interpretation and limitations

The installed `db-default-deny` policy isolates ingress to pods in
`seg-db`, while `allow-app-to-database` explicitly permits TCP port
80 from `app=app-server` pods in `seg-app` to `app=database` pods.

The web-server-to-database request previously failed with
`Connection refused`. That failure alone does not establish that
NetworkPolicy caused the rejection.

These results document the tested paths and installed policy
configuration; they do not prove enforcement for every possible
network path. Automatic quarantine remains disabled.
