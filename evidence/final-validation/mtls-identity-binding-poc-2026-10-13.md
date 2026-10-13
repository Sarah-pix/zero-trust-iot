# mTLS Device Identity-Binding Proof of Concept

**Date:** 2026-10-13  
**Status:** Local proof of concept passed  
**Environment:** Local Python HTTPS server, OpenSSL test CA, temporary test certificates

## Objective

Validate a layered IoT device-authentication design combining mutual TLS
(mTLS), certificate-to-device identity binding, and the existing HMAC
challenge-response authentication.

## Test results

| Test | Expected result | Observed result |
|---|---|---|
| Matching certificate requests its own challenge | Allowed | HTTP 200 |
| Certificate for iot-test-01 requests a challenge for iot-sensor-001 | Rejected | HTTP 403 |
| Certificate for iot-test-01 submits telemetry claiming iot-sensor-001 | Rejected | HTTP 403 |
| Trusted certificate submits unsigned telemetry | Rejected | HTTP 401 |
| Matching certificate submits correctly signed telemetry | Accepted | HTTP 200 |
| Real TLS peer certificate URI SAN extraction | Correct device identity | Passed |
| Certificate identity mapping unit cases | All six cases match expectations | Passed |
| Existing telemetry receiver unit tests | All tests pass | 6 passed |

## Security observations

- The local TLS server required a client certificate issued by the test CA.
- The test client negotiated TLS 1.3.
- The sensor certificate contained the URI SAN
  `urn:iot:device:iot-test-01`.
- The temporary identity-binding handler checked certificate identity
  on both the challenge and telemetry endpoints.
- Existing HMAC authentication remained required after TLS authentication.
- Modified or unsigned telemetry was not accepted by the existing
  authentication checks.
- The local assessment function was stubbed to avoid calling the live
  security monitor.

## Scope and limitations

This was a local proof of concept. The identity-binding handler and test
certificates remain under `/tmp/iot-mtls-lab`; they were not integrated
into the production receiver or Kubernetes deployment.

The test CA and certificates are for laboratory use only. This test does
not establish production readiness, certificate revocation, automated
renewal, production CA trust management, or TLS configuration for the
deployed receiver.

No Kubernetes workloads, deployments, services, network policies, or
production secrets were changed as part of this test sequence.

## Recommended next steps

1. Review the identity-binding implementation before integrating it into
   the receiver.
2. Define production certificate issuance, renewal, revocation, and trust
   management.
3. Plan server-side TLS configuration and client certificate provisioning.
4. Add permanent automated tests for certificate identity mismatches.
5. Validate the deployment plan separately before making cluster changes.
