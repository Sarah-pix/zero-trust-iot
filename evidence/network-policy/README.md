# Network Policy Evidence

## Environment
Single-node K3s lab for the Zero-Trust IoT microsegmentation project.

## Observations
- `allow-telemetry-to-security-monitor` selects the
  `zero-trust-security-monitor` pods and permits TCP/8082 ingress
  from `telemetry-receiver` in `seg-app`.
- `monitor-to-event-receiver-egress` permits TCP/8083 egress from
  the security monitor to `zero-trust-event-receiver` in `seg-iot`.
- Installed K3s network-policy chains contain rules for the monitor
  ingress policy and the security default-deny policy.
- At evidence collection, the monitor ingress allow rules showed
  62 packets / 3,720 bytes.
- The security default-deny NFLOG rule showed 22 packets / 1,702 bytes.
- The telemetry receiver successfully reached the security monitor health
  endpoint.
- The security monitor successfully reached the event receiver health
  endpoint. The receiver reported mode `READ_ONLY`.
- An earlier request from `app-server` to the monitor failed with curl
  exit code 7 and HTTP 000. This confirms a connection failure, but does
  not alone prove that NetworkPolicy caused that specific failure.
- Firewall counters are cumulative and are not attributed to an individual
  test unless counters are measured around that test.

## Safety
Automatic quarantine remains disabled. No live quarantine action was
performed as part of these network-policy checks.

## Raw evidence
See `snapshot.txt` for the captured policies, firewall rules, health checks,
and connection-test observation.
