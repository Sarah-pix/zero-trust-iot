# Phase 5 — Validation Report

Date: 2026-10-28

## 1. Baseline

The following baseline snapshots were collected before further
validation:

- `evidence/phase-5/networkpolicies-baseline.yaml`
- `evidence/phase-5/pods-baseline.txt`

These are configuration and workload snapshots, not a complete
cluster backup.

## 2. Database Microsegmentation Tests

### Test A — Application to database

- Source: `app-server` in namespace `seg-app`
- Destination: `database` service in namespace `seg-db`
- Destination port: TCP 80
- Observed result: HTTP 200 OK
- Outcome: PASS for connectivity

The destination workload serves the default NGINX welcome page and
is not a database engine.

### Test B — Web server to database

- Source: `web-server` in namespace `seg-web`
- Destination: `database` service in namespace `seg-db`
- Destination port: TCP 80
- Observed result: Connection refused; exit code 1
- Outcome: Connection failure observed

The connection failure is consistent with the intended restriction,
but does not by itself prove that NetworkPolicy caused the failure.

## 3. Policy Configuration

The `db-default-deny` policy selects all pods in `seg-db` and
isolates ingress traffic.

The `allow-app-to-database` policy permits TCP port 80 to pods
labelled `app=database` from pods labelled `app=app-server` in
namespace `seg-app`.

## 4. Safety and Limitations

Automatic quarantine remains disabled. Security-event processing
continues in READ_ONLY mode.

The results verify the recorded connectivity outcomes and installed
policy configuration. They do not establish enforcement across every
possible network path.
