# Database Microsegmentation Connectivity Test

Date: 2026-10-13
Environment: K3s on Ubuntu under WSL2

## Objective

Compare database connectivity from an authorized app-server pod and an IoT device pod.

## Environment

- Database namespace: `seg-db`
- Database pod: `database-55b8dcdf44-29v2g`
- Database pod IP: `10.42.0.10`
- Database service: `10.43.115.253:80`
- Database application: Nginx
- IoT pod: `iot-device-559975749b-pndnf`
- IoT pod IP: `10.42.0.9`
- App-server pod: `app-server-85b7864cc6-fkd96`
- App-server pod IP: `10.42.0.12`

## Relevant policies

- `seg-db/db-default-deny`: selects all database namespace pods for ingress isolation.
- `seg-db/allow-app-to-database`: allows ingress from app-server pods in namespace `seg-app`.
- `seg-iot/iot-egress-to-app`: permits eligible IoT pods to egress to namespace `seg-app` on TCP port 80.
- Kubernetes NetworkPolicies are additive; effective connectivity depends on all applicable source egress and destination ingress policies.

## Test results

### 1. Database local health

Command:
`kubectl -n seg-db exec deploy/database -- sh -c 'wget -S -O /dev/null -T 3 http://127.0.0.1:80/ 2>&1'`

Result: HTTP 200 OK. Nginx is listening on TCP port 80.

### 2. Authorized app-server to database path

Command:
`kubectl -n seg-app exec deploy/app-server -- sh -c 'wget -S -O /dev/null -T 5 http://10.42.0.10:80/ 2>&1'`

Result: HTTP 200 OK. The response contained 896 bytes of HTML.

### 3. IoT device to database path

Command:
`kubectl -n seg-iot exec iot-device-559975749b-pndnf -- sh -c 'wget -S -O /dev/null -T 5 http://10.42.0.10:80/ 2>&1'`

Result: Connection refused; command exited with code 1.

### 4. IoT device to app-server path

The IoT pod previously accessed `10.42.0.12:80` successfully and received HTTP 200 OK from Nginx.

## Interpretation and limitations

The results show a working database application and successful connectivity from the authorized app-server pod, while the IoT-to-database connection was refused. This comparative result is consistent with the intended microsegmentation design.

The refusal alone does not conclusively attribute the failure to NetworkPolicy enforcement. The tests did not capture packet-level evidence linking the failed connection to a specific policy rule. Earlier iptables rule and counter observations were cumulative or reset between observations and could not be reliably correlated to this particular request.

Conclusion: comparative connectivity behavior is consistent with the intended access policy; packet-level attribution remains unconfirmed.

## Safety

No NetworkPolicies or firewall rules were changed during these tests. No pods or K3s services were restarted as part of the probes.
