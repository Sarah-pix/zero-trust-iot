# Zero-Trust IoT Microsegmentation Verification Report

## 1. Scope

This report records observed verification results for the Kubernetes
microsegmentation environment. It covers authorized and unauthorized
network access, security-monitor connectivity, and event-receiver behavior.

The event receiver remains in READ_ONLY mode. No live quarantine action
was performed.

## 2. Network-policy verification

### Authorized telemetry path

The telemetry-receiver workload in namespace `seg-app` successfully
connected to the zero-trust security monitor in namespace `seg-security`
on TCP port 8082.

Observed health response:

`{"status":"healthy"}`

This confirms the tested authorized path was functional at the time of
the check.

### Unauthorized application path

The app-server workload in `seg-app` attempted to connect to the
security monitor on TCP port 8082. The attempt failed with curl exit
code 7 and HTTP status 000.

This is consistent with the intended ingress restriction. The failed
connection alone does not prove which individual policy rule caused it.

### Policy counters

NFLOG counters associated with security policy chains increased during
the recorded tests. These counters provide supporting evidence of
traffic matching policy rules, but the cumulative counters do not by
themselves attribute every packet to a particular test request.

See `evidence/network-policy/` for the recorded snapshots and controlled
isolation test.

## 3. Event-receiver verification

The security monitor successfully reached the event receiver health
endpoint on TCP port 8083. The receiver returned:

`{"status":"healthy","mode":"READ_ONLY"}`

Receiver logs showed accepted low-risk events resulting in
`NO_QUARANTINE`, with `kubernetes_changed` set to `false`.

The receiver's current target-validation code checks the expected
workload, namespace, pod selector, running phase, readiness, and
quarantine state before making a decision.

The health handler for `/health` returns a simple status response and
does not perform registry loading or Kubernetes API lookups.

## 4. Receiver probe instability

Kubernetes recorded intermittent liveness and readiness probe timeouts
with `context deadline exceeded`. Separate manual checks succeeded:
five health requests through the service returned HTTP 200, and 15
local health requests returned HTTP 200. Most local requests completed
within milliseconds, with two slower samples of approximately 0.1 and
0.4 seconds.

These successful manual checks do not rule out intermittent probe
failures. The root cause has not been established.

The last recorded container termination had exit code 137. This code
alone does not establish whether the container was killed by an
out-of-memory condition or for another reason.

No probe configuration change is claimed in this report.

## 5. Permissions and safety controls

The `quarantine-controller` Role was inspected and grants `get` and
`list` access to pods in namespace `seg-iot`; no pod mutation verbs
were observed in the listed permissions.

The event receiver remains in `READ_ONLY` mode. No workload labels
were changed and no live quarantine action was executed as part of
these checks.

## 6. Limitations

- Results describe the tested workloads and paths at the time of
  observation; they do not prove every possible traffic path is isolated.
- NFLOG counters are cumulative and are not sufficient on their own
  to attribute all traffic to a specific test.
- The intermittent health-probe timeout root cause remains unresolved.
- Exit code 137 is not, by itself, proof of an out-of-memory kill.

## 7. Evidence references

- `evidence/network-policy/README.md`
- `evidence/network-policy/snapshot.txt`
- `evidence/network-policy/controlled-isolation-test.txt`
