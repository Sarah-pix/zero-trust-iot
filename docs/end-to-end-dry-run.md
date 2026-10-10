# Zero Trust IoT — End-to-End Dry-Run Test

**Date:** 10 October 2026
**Environment:** Ubuntu on WSL2, K3s
**Status:** Passed

## Test input

- Device ID: `quarantine-test-01`
- Temperature: 99°C
- Humidity: 54.2%
- Battery: 88%

## Security assessment

- Receiver accepted the reading.
- HTTP response: 200
- Risk score: 40
- Risk level: HIGH
- Reason: `temperature_out_of_range`
- Action: `ALERT`

## Quarantine decision

- Test target: `quarantine-test` in namespace `seg-iot`
- Target status: Running and Ready
- Decision: `WOULD_QUARANTINE`
- Planned label: `security-state=quarantined`
- Dry-run: true
- Kubernetes changed: false

## Conclusion

A real security-monitor assessment was saved from the telemetry receiver response and passed to the existing quarantine controller in dry-run mode. The controller validated the designated test workload and planned quarantine without modifying Kubernetes resources.

## Limitations

The handoff was orchestrated by a local test command. Automatic event delivery from the security monitor to the quarantine controller and live quarantine enforcement were not tested or enabled.
