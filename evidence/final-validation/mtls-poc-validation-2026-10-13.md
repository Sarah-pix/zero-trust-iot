# Zero-Trust IoT mTLS Proof-of-Concept Validation

**Date:** 2026-10-13  
**Branch:** `feature/receiver-mtls`  
**Status:** Local validation passed; deployment not approved

## 1. Scope

This milestone adds an opt-in mutual TLS (mTLS) path to the telemetry
receiver. When `MTLS_REQUIRED=true`, the receiver requires a trusted client
certificate and checks that its registered device identity matches the
device ID used in challenge and telemetry requests.

The existing HMAC challenge-response authentication remains enabled.

The default `MTLS_REQUIRED=false` preserves the existing HTTP behavior for
the current tests and deployment. This default is not a production mTLS
security guarantee.

## 2. Automated test results

| Test suite | Result |
|---|---:|
| Telemetry receiver | 6/6 passed |
| Certificate identity | 7/7 passed |
| mTLS receiver integration | 6/6 passed |
| **Total** | **19/19 passed** |

Coverage includes unsigned telemetry rejection, unknown-device rejection,
certificate identity matching, duplicate or missing URI SAN rejection,
cross-device identity mismatch, untrusted client certificate rejection,
and valid certificate-plus-HMAC telemetry acceptance.

## 3. Container-level validation

Test image:
`zero-trust-telemetry:mtls-poc-20261013-r3`

Verified:
- The image starts as non-root UID/GID `10001:10001`.
- The certificate identity module is readable by the runtime user.
- The container starts with `MTLS_REQUIRED=true` and the test TLS files.
- The server certificate validates for `localhost` using the local test CA.
- A connection without a client certificate fails with a TLS
  `certificate required` alert.
- A trusted client certificate completes the TLS handshake.

Limitation: the trusted-client HTTP challenge returned 403 because the
disposable container did not have the device credential secret mounted.
This was not a successful end-to-end container telemetry acceptance test.
The automated integration suite separately verified valid certificate plus
HMAC acceptance.

All test certificates were local, temporary proof-of-concept material.
They must not be reused for deployment.

## 4. Relevant implementation commits

- `706731d` Add opt-in mTLS device identity binding
- `5986788` Add local mTLS receiver integration tests
- `fc423d5` Fix certificate identity module permissions in image

## 5. Deployment-readiness checklist

Do not deploy until each item has been reviewed and verified:

- [ ] Decide and approve the deployment architecture and rollout/rollback plan.
- [ ] Issue a server certificate for the actual service DNS names and validate
      its SANs, expiry, issuer, and key usage.
- [ ] Store the server private key in an approved secret store; mount it
      read-only with permissions that permit UID 10001 to read it without
      making it world-readable.
- [ ] Provide the approved client CA bundle and document certificate rotation
      and revocation procedures.
- [ ] Issue per-device client certificates with exactly one approved URI SAN:
      `urn:iot:device:<registered-device-id>`.
- [ ] Confirm device IDs in certificates exactly match the device registry.
- [ ] Mount existing device credential material read-only and validate access
      as UID 10001 without printing secret values.
- [ ] Set `MTLS_REQUIRED=true` and configure `MTLS_SERVER_CERT`,
      `MTLS_SERVER_KEY`, and `MTLS_CLIENT_CA` only in the reviewed deployment.
- [ ] Confirm probes, service routing, client libraries, and all callers support
      HTTPS/mTLS; do not assume the current HTTP deployment is compatible.
- [ ] Test trusted, untrusted, missing-certificate, expired-certificate,
      wrong-device-identity, unsigned, tampered, and replayed requests.
- [ ] Confirm logs do not disclose private keys, credential contents, or
      sensitive certificate material.
- [ ] Review NetworkPolicies and service exposure separately; mTLS does not
      replace network segmentation.
- [ ] Define monitoring, alerting, rollback criteria, and a maintenance window.
- [ ] Obtain explicit approval before any Kubernetes resource changes or rollout.

## 6. Current operational status

The live Kubernetes deployment has not been changed as part of this milestone.
The disposable local test container and its temporary certificate directory
were removed.

This report documents local proof-of-concept evidence only. It does not
constitute production security approval.
