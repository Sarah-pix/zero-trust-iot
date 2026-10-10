# Zero Trust IoT — Quarantine Controller Test Results

**Test date:** 10 October 2026  
**Environment:** Ubuntu on WSL2, K3s Kubernetes  
**Overall status:** Dry-run tests passed

## 1. Test target validation

- Namespace: `seg-iot`
- Test workload: `quarantine-test`
- Pod status: `Running`
- Readiness: `1/1`
- Target device ID: `quarantine-test-01`

## 2. HIGH-risk decision test

**Input**
- Risk level: `HIGH`
- Action: `ALERT`

**Observed result**
- Decision: `WOULD_QUARANTINE`
- Planned label: `security-state=quarantined`
- Dry-run: `true`
- Kubernetes changed: `false`

**Status:** Passed

## 3. LOW-risk decision test

**Input**
- Risk level: `LOW`
- Action: `ACCEPT`

**Observed result**
- Decision: `NO_QUARANTINE`
- Planned label change: `null`
- Dry-run: `true`
- Kubernetes changed: `false`

**Status:** Passed

## 4. Least-privilege permission check

Command:
`kubectl auth can-i patch pods -n seg-iot --as=system:serviceaccount:seg-iot:quarantine-controller`

Observed result: `no`

The quarantine controller service account cannot patch pods in the `seg-iot` namespace.

## 5. Unit tests

Five quarantine-controller unit tests passed:
- HIGH-risk alert plans quarantine.
- LOW-risk input does not plan quarantine.
- Main IoT device is rejected.
- Unknown device is rejected.
- Unready target is rejected.

## Conclusion

The quarantine controller's dry-run decision logic and safety checks passed the tests described above. No Kubernetes resources were changed by these dry-run tests.

**Limitation:** This verifies quarantine planning, not live quarantine enforcement or automatic device isolation. Those capabilities remain unimplemented or unvalidated by these tests.
