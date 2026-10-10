# Zero Trust IoT Microsegmentation — Connectivity Test Results

Date: 2026-10-09
Environment: WSL2 Ubuntu, K3s, Kubernetes NetworkPolicies

## Tests

| Source | Destination | Observed result |
|---|---|---|
| App server (seg-app) | Database (seg-db) | NGINX response received |
| IoT device (seg-iot) | Application (seg-app) | NGINX response received |
| IoT device (seg-iot) | Database (seg-db) | Connection refused |
| IoT device (seg-iot) | Kubernetes DNS | Service name resolved successfully |
| IoT device (seg-iot) | example.com over HTTP | Connection refused |

## Notes

- Database access is explicitly allowed from pods labeled app=app-server in namespace seg-app.
- IoT egress policies permit DNS and HTTP traffic to the application namespace.
- Failed connections are consistent with the intended restrictions, but require firewall-level tracing to conclusively attribute the rejection to a specific NetworkPolicy.
- The database workload currently uses nginx:alpine as a placeholder, not a real database engine.

## IoT Telemetry Receiver Integration

**Status:** Successful
**Kubernetes namespace:** seg-app
**Receiver service:** telemetry-receiver:8080
**IoT namespace:** seg-iot

### Test: Telemetry from the actual IoT pod

- Source pod: iot-device-559975749b-pndnf
- Source pod IP: 10.42.0.9
- Destination: telemetry-receiver.seg-app.svc.cluster.local:8080
- Endpoint: POST /telemetry
- HTTP response: 200 OK
- Receiver response: accepted
- Device ID: iot-device-001
- Temperature: 28.1 C
- Humidity: 54.2%
- Battery: 88%

### Security policies applied

- seg-iot/iot-egress-to-telemetry
- seg-app/allow-iot-to-telemetry-receiver

The receiver logs confirmed that the telemetry request from the IoT pod
was processed successfully. The temporary telemetry-client pod was deleted.

### Security note

Successful telemetry delivery confirms the permitted communication path.
Unauthorized traffic blocking must be verified separately with negative tests.

## Negative Test: Unauthorized Telemetry Access

**Status:** Connection failed; receiver did not log the request.

- Source pod: unauthorized-client
- Source namespace: seg-app
- Destination: telemetry-receiver:8080
- Test device ID: unauthorized-test
- Observed result: curl exit code 7 (connection failed)
- Receiver logs: no unauthorized-test entry observed

### Interpretation

The authorized IoT telemetry request succeeded, while the unauthorized
client connection failed under the active NetworkPolicy configuration.
This demonstrates the expected access-control behavior in these tests.
The connection failure alone does not identify a single NetworkPolicy
as the cause; packet-level tracing would be needed for definitive attribution.

## Continuous Python Sensor Simulator Integration

**Status:** Successful

- Simulator: iot/sensor_simulator.py
- Device ID: iot-sensor-001
- Receiver: telemetry-receiver in namespace seg-app
- Transport: HTTP POST /telemetry
- Interval: approximately 5 seconds
- Access method: local Kubernetes port-forward on 127.0.0.1:8080
- Verification: receiver logs show repeated sensor payloads and HTTP 200 responses
- Sensor fields: timestamp, temperature, humidity and battery percentage

The Python simulator successfully delivered continuous readings to the
Kubernetes-hosted telemetry receiver. This test used a local port-forward;
direct physical-device connectivity has not yet been verified.

## Telemetry-to-Security-Monitor Integration Test

**Date:** 2026-10-09

### Objective
Verify that the telemetry receiver forwards incoming IoT readings to the Zero Trust security monitor for risk assessment.

### Test 1: Normal Telemetry
- Device ID: `iot-normal-test`
- Temperature: 28.1 C
- Humidity: 54.2%
- Battery: 88%
- Risk score: 0/100
- Risk level: LOW
- Decision: ACCEPT
- Result: PASS

### Test 2: Abnormal Temperature
- Device ID: `iot-abnormal-test`
- Temperature: 99 C
- Humidity: 54.2%
- Battery: 88%
- Risk score: 40/100
- Risk level: HIGH
- Reason: `temperature_out_of_range`
- Decision: ALERT
- Result: PASS

### Monitor Log Verification
The security monitor recorded both assessment events and returned HTTP 200 for both `/evaluate` requests.

### Conclusion
The Kubernetes-hosted telemetry receiver successfully forwards readings to the Zero Trust security monitor. Normal readings receive an ACCEPT decision, while the configured abnormal-temperature test receives a HIGH-risk ALERT.

**Scope note:** ALERT is currently a risk decision, not automatic device quarantine. These tests use simulated telemetry and do not yet demonstrate physical IoT hardware or dynamic isolation.

## Quarantine Policy Test

**Date:** 2026-10-09

### Objective
Test a Kubernetes NetworkPolicy that isolates IoT pods labeled `security-state=quarantined`.

### Procedure and Results
1. Applied the `iot-quarantine` NetworkPolicy in `seg-iot`.
2. Added `security-state=quarantined` to the IoT test pod.
3. Inspected the policy and confirmed that selected pods have no ingress or egress allowances under that policy.
4. Attempted telemetry delivery while quarantined. The request failed with a DNS hostname-resolution error, consistent with DNS egress being blocked.
5. Removed the quarantine label to restore the pod's normal policy selection.
6. Retested telemetry delivery successfully.

### Recovery Test
- Device ID: `iot-restored-test`
- Risk score: 0/100
- Risk level: LOW
- Decision: ACCEPT
- Result: PASS

### Limitations
The quarantine label was applied manually; automated response to an ALERT is not yet implemented. The failed DNS lookup did not independently verify every network path, and no physical IoT hardware was tested. Kubernetes NetworkPolicies are additive, so complete isolation depends on all other applicable policies and their selectors.

### Conclusion
The quarantine policy selected the labeled IoT pod, and normal telemetry connectivity was restored after the label was removed. Further testing is needed to verify all ingress and egress paths during quarantine and to implement automated risk-based isolation.

## Registered Device Monitor-to-Controller Integration Test

- Device ID: iot-test-01
- Registered namespace: seg-iot
- Registered workload: iot-device
- Input temperature: 99 C
- Input humidity: 54.2 percent
- Input battery: 88 percent
- Monitor risk score: 40
- Monitor risk level: HIGH
- Monitor action: ALERT
- Controller decision: WOULD_QUARANTINE
- Dry run: true
- Kubernetes changed: false
- Result: PASS

The live security monitor response was piped into the quarantine
controller. The controller validated the registered device and
produced the expected dry-run decision. No Kubernetes resources
were changed by this test.

Scope limitation: this test verifies risk assessment and the
quarantine decision only. It does not demonstrate automatic
quarantine, physical IoT device isolation, or end-to-end enforcement
of all network paths.

## Temporary Pod Quarantine and Recovery Test

- Test pod: quarantine-test
- Namespace: seg-iot
- Baseline DNS resolution: PASS
- Quarantine label applied: security-state=quarantined
- DNS lookup while quarantined: FAILED as expected
- Direct telemetry ClusterIP connection: FAILED
- Quarantine label removed: PASS
- DNS resolution after recovery: PASS
- Main iot-device Deployment: left untouched
- Result: PASS for label-based DNS blocking and recovery

Scope limitation: failed connectivity attempts are consistent with
quarantine enforcement but do not independently prove that every
network path is blocked or identify the precise cause of every
connection failure. Automatic controller-driven quarantine is
not yet enabled.

### 5. Quarantine Recovery Verification

- Temporary pod: quarantine-test
- Namespace: seg-iot
- Quarantine label removed: Confirmed
- Pod status after recovery: Running (1/1 Ready)
- DNS lookup after recovery: PASS
- Telemetry receiver DNS result: 10.43.134.43
- Main iot-device workload: Left untouched
- Conclusion: DNS access recovered after the quarantine label was removed.
- Limitation: The direct telemetry connection returned Connection refused during quarantine; this result alone does not establish that NetworkPolicy caused the failure.

## Quarantine Controller Dry-Run Verification — 10 October 2026

### High-risk event
- Input: device_id=quarantine-test-01, risk_level=HIGH, action=ALERT
- Decision: WOULD_QUARANTINE
- Target validation: Running and ready
- Planned label: security-state=quarantined
- dry_run: true
- kubernetes_changed: false
- Result: PASS

### Low-risk event
- Input: device_id=quarantine-test-01, risk_level=LOW, action=ACCEPT
- Decision: NO_QUARANTINE
- Planned label change: none
- dry_run: true
- kubernetes_changed: false
- Result: PASS

### Safety and permissions
- Test pod remained Running and ready.
- Test pod retained app=quarantine-test without a quarantine label.
- Controller service account can read pods.
- Controller service account cannot patch pods.
- Automatic quarantine remains disabled.
- Result: PASS

### Scope
These results verify dry-run decision logic, target validation,
and read-only RBAC. They do not establish that live quarantine,
recovery, or physical IoT enforcement has been fully tested.
