# Zero-Trust IoT Microsegmentation — Final Validation

Date: 2026-10-13
Environment: K3s on Ubuntu under WSL2
Repository branch: main

## 1. Validation objective

Consolidate the observed workload health, database ingress microsegmentation
results, event receiver operating mode, and quarantine-controller permissions.

## 2. Workload health

At the time of inspection, the following core workloads were Running and Ready:

- IoT device
- Database
- App server
- Telemetry receiver
- IoT sensor simulator
- Quarantine controller
- Event receiver
- Security monitor
- Zero-trust security monitor
- Web server

One-shot test clients in Completed state are expected after their jobs finish.
The event receiver and zero-trust security monitor had prior container restarts;
the cause was not established by this validation.

## 3. Database microsegmentation

Observed test results:

- App-server pod (10.42.0.12) to database pod (10.42.0.10), TCP 80:
  HTTP 200 OK.
- IoT device pod (10.42.0.9) to database pod (10.42.0.10), TCP 80:
  connection refused.
- The allow-app-to-database policy ipsets contained the app-server source
  address and database destination address.
- During controlled sequential tests, the allow-policy mark and return
  counters increased to 2 packets / 120 bytes each.
- The db-default-deny NFLOG counter increased to 2 packets / 120 bytes.

These observations are consistent with the intended database ingress
microsegmentation behavior. The counter snapshots were cumulative and the
tests were sequential; no packet capture conclusively attributed a particular
packet to an individual request and enforcement rule.

See:
- ../probe-diagnostics/database-microsegmentation-test-2026-10-13.md
- ../probe-diagnostics/networkpolicy-investigation-2026-10-13.txt
- ../probe-diagnostics/database-policy-counter-validation-2026-10-13.md

## 4. Event receiver safety

The live health endpoint returned:

{"status": "healthy", "mode": "READ_ONLY"}

Recent event logs reported:
- mode: READ_ONLY
- decision: NO_QUARANTINE
- kubernetes_changed: false

Event submissions and health requests returned HTTP 200.

## 5. Quarantine-controller RBAC

The Role named quarantine-controller in namespace seg-iot grants only:
- API group: core
- Resource: pods
- Verbs: get, list

The corresponding RoleBinding binds this Role to the
seg-iot/quarantine-controller service account.

Authorization checks for that service account returned "no" for:
- patch pods in seg-iot
- delete pods in seg-iot
- patch NetworkPolicies in seg-iot
- create NetworkPolicies in seg-iot

This Role does not grant write permissions. These checks do not, by themselves,
prove the absence of every possible permission through all identities,
bindings, namespaces, or external mechanisms.

## 6. Safety and change control

- No NetworkPolicies or firewall rules were changed for the connectivity tests.
- No pods or K3s services were restarted as part of those tests.
- The event receiver remains in READ_ONLY mode.
- Observed event decisions were NO_QUARANTINE.
- No automatic quarantine action was performed during the observed tests.

## 7. Overall assessment

The collected results support the intended database ingress microsegmentation
and the observed read-only safety posture.

The evidence is strong enough to document these test outcomes, but it is not
a universal proof of every policy path or every possible Kubernetes permission.
The previously observed workload restarts remain unexplained.

No enforcement changes are recommended as part of this validation step.
