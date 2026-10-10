# Live IoT Telemetry Test

**Date:** 2026-10-10  
**Status:** Passed

## Environment

- Kubernetes: K3s on WSL2 Ubuntu
- Simulator image: zero-trust-iot-simulator:1.0
- Simulator namespace: seg-iot
- Receiver namespace: seg-app
- Receiver Service port: TCP 8080

## Test Results

- The simulator pod reached Running and Ready.
- The simulator sent telemetry at approximately five-second intervals.
- Six consecutive sensor readings were observed in receiver logs.
- Each reading produced a security assessment.
- All six observed readings returned risk score 0, risk level LOW, and action ACCEPT.
- The receiver returned HTTP 200 for successful telemetry requests.

## Network Security

- Default-deny network policies remain enabled.
- Simulator egress is restricted to the telemetry receiver on TCP 8080.
- Receiver ingress permits the registered IoT device workload and the simulator workload on TCP 8080.

## Limitations

- These readings came from a software simulator, not a physical sensor.
- This test does not establish private 5G integration.
- Automatic quarantine remains disabled.
- High-risk behavior and quarantine recovery require separate tests.

## Conclusion

The simulator-to-receiver telemetry path and the receiver-to-security-monitor assessment path were observed working for multiple consecutive readings.
