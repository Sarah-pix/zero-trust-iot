# Database NetworkPolicy Counter Validation

Date: 2026-10-13
Environment: K3s on Ubuntu under WSL2

## Objective

Compare authorized app-server access and unauthorized IoT access to the database while observing installed NetworkPolicy counters.

## Observed policy scope

- Authorized app-server pod IP: 10.42.0.12
- IoT device pod IP: 10.42.0.9
- Database pod IP: 10.42.0.10
- `allow-app-to-database` source ipset contained 10.42.0.12.
- Its destination ipset contained 10.42.0.10.

## Test results

### App-server to database

The request to `http://10.42.0.10:80/` returned HTTP 200 OK from Nginx, with 896 bytes of HTML.

After the controlled tests, the `allow-app-to-database` mark and return rules showed 2 packets and 120 bytes each.

### IoT device to database

The request to `http://10.42.0.10:80/` returned `Connection refused` and exited with code 1.

The `db-default-deny` NFLOG rule counter increased from 0 packets / 0 bytes before the tests to 2 packets / 120 bytes after the tests.

## Interpretation and limitations

The successful app-server request, refused IoT request, policy ipset membership, and counter changes are consistent with the intended database ingress microsegmentation behavior.

The counter snapshots were cumulative and the requests were executed sequentially. They do not independently establish exact per-request packet attribution. No packet capture successfully correlated the individual IoT request with a specific enforcement rule.

No NetworkPolicies or firewall rules were changed for these tests. No pods or K3s services were restarted.

## Safety

The event receiver remains configured for READ_ONLY operation. Automatic quarantine remains disabled.
