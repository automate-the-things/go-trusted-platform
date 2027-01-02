# Monitoring a node

> **Status: NORMATIVE** · Scope: health probes, metrics and logs of `platformd` and `gatewayd` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

---

## What to watch

| Source | Serves | Good for |
|---|---|---|
| Health probes on `platformd` | HTTP 200 or 503 | Load balancers and uptime checks |
| `platformctl health` | One state per component | Alerts that name the component |
| `GET /api/v1/platform/metrics` | JSON | CPU, memory and disk use, state of the services |
| Platform logs | JSON records | Finding out why something happened |
| `gatewayd` metrics | Prometheus text | Tunnels, BGP sessions, VPN, firewall |

**`platformd` has no Prometheus endpoint.** To graph its figures, read the JSON
endpoint below from your collector. `gatewayd` has one, and it is off by
default.

---

## Prerequisites

- A running node and a `platformctl` context that points at it
  ([../daemon/user.md](../daemon/user.md#first-contact)).
- For the `/api/v1/platform` routes: a token of a user who holds the role
  `admin`.
- `curl` and `jq` for the examples.

The examples use:

```bash
API=https://platform.example.com/api/v1/platform
AUTH="Authorization: Bearer $TOKEN"
```

On a listener that requires client certificates, add
`--cert client.pem --key client-key.pem --cacert ca.pem` to `curl`.

---

## Is the node up

Three probes answer without a credential:

| Probe | Fails with 503 when | Use it for |
|---|---|---|
| `/health/live` | The process does not serve (no answer at all) | Restarting the node |
| `/health/ready` | A component is unhealthy | Taking the node out of rotation |
| `/health` | A component is degraded or unhealthy | A dashboard light |

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://platform.example.com/health/ready
```

Do not take a node out of rotation on `/health`: a lost time source makes it
fail while the node still works.

---

## Which component has a problem

```bash
platformctl health --detailed
```

**The command exits with 0 whatever the state is.** It fails only when it cannot
reach the node. In a script, read the state:

```bash
test "$(platformctl -o json health | jq -r .status)" = HEALTHY
```

Component names need the Unix, gRPC or embedded transport.
[../health/user.md](../health/user.md#which-components-you-will-see) lists the
components and what makes each one degraded or unhealthy.

---

## Alerts to start with

| Alert on | Why | What to do |
|---|---|---|
| `/health/ready` is not 200 | A component does not work | `platformctl health --detailed` |
| `ca` is `DEGRADED` | The root certificate expires within 30 days, or the CA is not complete | Plan the renewal ([../ca/user.md](../ca/user.md)) |
| `ntp` is `DEGRADED` | The clock is not trusted; certificate and token checks can fail | [../ntp/user.md](../ntp/user.md#watching-it-from-monitoring) |
| `diskUsagePercent` is above 80 | Logs and data fill the disk | Free space or add a disk |
| `gatewayd_tunnel_up` is 0 | A tunnel is down | [../gateway/user.md](../gateway/user.md#checking-a-gateway) |
| `gatewayd_bgp_peer_established` is 0 | A BGP session is down | [../gateway/user.md](../gateway/user.md#checking-a-gateway) |

The 80 percent is a starting value. Choose one that leaves you time to react.

---

## CPU, memory, disk and services

```bash
curl -s -H "$AUTH" "$API/metrics" | jq .payload.metrics
```

| Field | Meaning |
|---|---|
| `cpuUsagePercent`, `memoryUsagePercent` | Use of the host |
| `diskUsagePercent` | Use of the file system that holds `/` |
| `overallStatus` | State of the platform |
| `services[]` | `name`, `displayName`, `status`, `healthy`, `lastCheck`, `message` |
| `system` | `os`, `arch`, `num_cpus`, `total_memory_mb`, `available_memory_mb`, `uptime` |
| `timestamp` | Time of the sample |

Read these with care:

- **`diskUsagePercent` covers `/` only.** If the data directory is on its own
  file system, watch that one with your host monitoring.
- `system.total_memory_mb` and `system.available_memory_mb` describe the
  memory of the `platformd` process, not of the host. Use
  `memoryUsagePercent` for the host.
- If the node cannot take a sample, the percentages are 0 and the node logs a
  warning. Treat three zeros as "no data".
- `activeConnections`, `requestsPerSecond`, `errorRate` and `latencyMs` are
  never filled.

The same base path serves `/status`, `/system`, `/version`, `/protocols` and
`/services`.

---

## Logs

### Search them

```bash
curl -s -H "$AUTH" -G "$API/logs" \
  -d level=WARN -d since=2030-01-01T00:00:00Z -d limit=100 | jq '.payload.entries'
```

| Parameter | Meaning |
|---|---|
| `service` | Only this service; repeat it for more than one |
| `level` | Lowest level: `DEBUG`, `INFO`, `WARN`, `ERROR`, `FATAL` or `SECURITY` |
| `since`, `until` | RFC 3339 times |
| `grep` | Only records whose message holds this text; upper and lower case are the same |
| `limit` | 200 unless set, at most 5000 |

The newest record comes first. To read on, send the reply's `next_cursor` as
`until`. `/logs/services` lists the names that `service` accepts, and
`/logs/stream` sends new records as server-sent events. A client that reads the
stream too slowly loses records.

### Ship them to another system

Read the file `<log-dir>/jsonl/platformd.jsonl`, one JSON record per line. It
holds `INFO` and above, and `DEBUG` too when debug is on. The node starts a new
file at 64 MiB and deletes old files, with a limit of 16 files and 14 days.
Ship records as they are written; the node is not an archive.

**Do not ship `<log-dir>/platformd.log`.** The node empties it at every start,
and without debug it holds errors only.

With the shipped systemd units, standard output also goes to the journal:

```bash
journalctl -u platformd --since -1h
```

---

## Prometheus metrics of a gateway

Turn the endpoint on in the `gatewayd` configuration and restart `gatewayd`:

```yaml
metrics:
  enabled: true
  listen: 127.0.0.1:9169
```

```bash
curl -s http://127.0.0.1:9169/metrics | grep '^gatewayd_'
```

**Restrict who can reach the endpoint.** Keep it on the loopback
address and let a local collector read it, or bind it to a management network
that only your collector can reach. If the address cannot be bound, `gatewayd`
does not start.

Every series carries the label `gateway`. The other labels are in the table.

| Metric | Labels | Meaning |
|---|---|---|
| `gatewayd_service_active` | `service` | The service runs |
| `gatewayd_service_healthy` | `service` | The service is healthy |
| `gatewayd_bgp_peer_established` | `peer`, `asn` | The BGP session is established |
| `gatewayd_bgp_peer_uptime_seconds` | `peer` | How long the session is up |
| `gatewayd_bgp_peer_prefixes` | `peer`, `direction` (`received`, `accepted`, `sent`) | Number of prefixes |
| `gatewayd_bfd_session_up` | `peer` | The BFD session is up |
| `gatewayd_bfd_failure_transitions_total` | `peer` | Times the session failed |
| `gatewayd_tunnel_up` | `tunnel`, `transport`, `uplink` | The tunnel is up |
| `gatewayd_tunnel_bytes_total` | `tunnel`, `direction` (`rx`, `tx`) | Bytes |
| `gatewayd_tunnel_packets_total` | `tunnel`, `direction` | Packets |
| `gatewayd_tunnel_last_rekey_timestamp_seconds` | `tunnel` | Last re-key; absent before the first |
| `gatewayd_uplink_policy_rules` | `uplink`, `table` | Policy routing rules |
| `gatewayd_uplink_bound_tunnels` | `uplink` | Tunnels bound to the uplink |
| `gatewayd_hostfw_installed` | `fingerprint` | The host packet filter is installed |
| `gatewayd_hostfw_rules` | none | Rules in the host packet filter |
| `gatewayd_firewall_flows` | none | Firewall flows |
| `gatewayd_nat_dnat_rules` | none | Destination NAT rules |
| `gatewayd_nat_pool_addresses` | `uplink` | Addresses in the NAT pool |
| `gatewayd_pipeline_installed` | `bridge`, `terminal` | The flow pipeline is installed |
| `gatewayd_vpn_leases_active` | `data_plane` | Active VPN leases |
| `gatewayd_vpn_admissions_total` | `outcome` (`admitted`, `refused`) | VPN admission decisions |
| `gatewayd_vpn_revocations_total` | `reason` | Revoked VPN sessions |
| `gatewayd_vpn_posture_violations_total` | `rule` | Posture violations |
| `gatewayd_vpn_reattest_duration_seconds` | none | Time of a repeated attestation (histogram) |

A service that the gateway does not run gives no series. An alert on a value of
0 therefore does not fire for it; use `absent()` where the series must exist.

---

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| 401 or 403 from `/api/v1/platform/…` | No valid token, or the user does not hold the role `admin` | Log in again, or ask for the role |
| All percentages are 0 | The node could not take a sample | Look for the warning in the log |
| `/logs` returns nothing | The level or the times exclude every record | Set `level=DEBUG` and remove `since` and `until` |
| No answer on port 9169 | `metrics.enabled` is `false`, or the endpoint is on another address | Check the `metrics` section |
| Everything is healthy and the component list is empty | The transport does not carry names | Use the Unix or gRPC transport |

---

## Where to go next

- [../health/user.md](../health/user.md): the states and the components
- [../gateway/user.md](../gateway/user.md#checking-a-gateway): commands that show a gateway's state
- [backup-restore.md](backup-restore.md): saving and restoring a node
- [upgrade.md](upgrade.md): installing a new version
