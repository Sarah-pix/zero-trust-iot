# Microsegmentation Connectivity Verification

Date: 2026-10-13
Environment: K3s on Ubuntu WSL2

## Successful connectivity tests

1. Security monitor to event receiver
   - Target: zero-trust-event-receiver.seg-iot.svc.cluster.local:8083
   - Result: HTTP 200
   - Response mode: READ_ONLY
   - Observed time: 0.135 seconds

2. Sensor simulator to event receiver
   - Target: zero-trust-event-receiver.seg-iot.svc.cluster.local:8083
   - Result: HTTP 200
   - Response mode: READ_ONLY
   - Observed time: 1.532 seconds

3. IoT device to telemetry receiver
   - Target: telemetry-receiver.seg-app.svc.cluster.local:8080
   - Result: TCP connection open

4. IoT device to app-server
   - Service target: app-server.seg-app.svc.cluster.local:80
   - Direct pod target: 10.42.0.12:80
   - Result: TCP connection open for both targets

## Unapproved-port test

- Targets: app-server service and pod IP
- Port: TCP 81
- Result: connection test command exited with code 1 for both targets
- Limitation: exact socket error was not captured; this result alone does not prove NetworkPolicy enforcement.

## Policy observations

- seg-iot has an ingress and egress default-deny policy.
- IoT-to-app egress allows TCP port 80 in seg-app.
- IoT-to-telemetry egress allows TCP port 8080 to telemetry-receiver.
- Quarantined IoT pods are selected by an isolation policy.

## Safety

- Event receiver remains READ_ONLY.
- Automatic quarantine remains disabled.
- No NetworkPolicy was modified during these tests.

## Conclusion

The listed allowed connectivity paths were reachable during testing.
The TCP 81 test failed consistently via both Service and direct Pod IP.
Further validation of the exact failure reason and CNI enforcement is required
before declaring unauthorized-port blocking conclusively proven.
