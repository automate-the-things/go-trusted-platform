# Cluster Reference Architecture

High-availability deployment configuration for go-trusted-platform.

## Architecture Overview

```
                        INTERNET
                            │
              ┌─────────────┴─────────────┐
              │         Gateways          │
              │  (Stateless, HA via VIP)  │
              ├─────────────┬─────────────┤
              │  gateway1   │  gateway2   │
              │  192.0.2.10 │  192.0.2.11 │
              │  (VIP: 192.0.2.1)         │
              └─────────────┴─────────────┘
                            │ Port 443
                            ▼
              ┌────────────────────────────────────────────┐
              │         Server/Controller Cluster          │
              │            (Raft for State HA)             │
              ├──────────────┬──────────────┬──────────────┤
              │   server1    │   server2    │   server3    │
              │ 198.51.100.1 │ 198.51.100.2 │ 198.51.100.3 │
              │  NodeID:1    │  NodeID:2    │  NodeID:3    │
              └──────────────┴──────────────┴──────────────┘
                            │
                            ▼
              ┌────────────────────────────────────────────┐
              │               Client Cluster               │
              │          (Run custom.example.com)          │
              ├──────────────┬──────────────┬──────────────┤
              │   client1    │   client2    │   client3    │
              │ 203.0.113.1  │ 203.0.113.2  │ 203.0.113.3  │
              └──────────────┴──────────────┴──────────────┘
```

## Network Configuration

| Node | IP Address | Role | Raft Port |
|------|-----------|------|-----------|
| gateway1 | 192.0.2.10 | Gateway | - |
| gateway2 | 192.0.2.11 | Gateway | - |
| VIP | 192.0.2.1 | Gateway anycast address | - |
| server1 | 198.51.100.1 | Controller | 63000 |
| server2 | 198.51.100.2 | Controller | 63000 |
| server3 | 198.51.100.3 | Controller | 63000 |
| client1 | 203.0.113.1 | Application | - |
| client2 | 203.0.113.2 | Application | - |
| client3 | 203.0.113.3 | Application | - |

Raft elects the leader; no server holds that role by configuration.

Every node resolves names through dnsmasq on 127.0.0.1:53
(`network.dnsmasq`). The servers forward to their own internal DNS on port
9053; the clients and gateways forward to server1's (`198.51.100.1:9053`).

## Secrets

No example carries a literal secret. Every password and SRK authorization
value is a `kms://` reference in the shipped-template form, for example
`kms://ca/root/keys/0/password?ensure=true&len=32&enc=base64`. The
`secrets:` section (`enabled: true`, `local-kms: true`) has platformd
resolve them through the node's embedded quicbaas SecretsService before
anything uses them; `ensure=true` generates the value on the first start.

Of the sections in `gateway1` and `gateway2`, gatewayd reads only `gateway:`. The
platformd sections those files also carry, secrets included, are never read
when gatewayd runs them.

`TestShippedExamples_LoadOnTheCurrentSchema` (`pkg/app/example_configs_test.go`)
loads every file here, and in `../standalone/`, the way platformd does and
refuses a literal secret.

## Deployment Order

Deploy nodes in this order to ensure proper cluster formation:

### Phase 1: Bootstrap Server Cluster

1. **Deploy server1**
   ```bash
   platformd --config /etc/trusted-platform/server1.example.com.yaml
   ```
   Server1 waits for a quorum of the members it lists.

2. **Deploy server2**
   ```bash
   platformd --config /etc/trusted-platform/server2.example.com.yaml
   ```
   With two of three members up, the cluster has quorum and elects a leader.

3. **Deploy server3**
   ```bash
   platformd --config /etc/trusted-platform/server3.example.com.yaml
   ```
   Server3 catches up as the third member. The servers may start in any
   order (see [Raft Bootstrap Procedure](#raft-bootstrap-procedure)).

### Phase 2: Deploy Gateways

`gateway1` and `gateway2` enable the load balancer, and gatewayd refuses to
start a load balancer without an OVS datapath
(`service load-balancer requires an enabled sdn: section with an ovs: subsection`).
The files carry no `sdn:` section. Before you start them, add an `sdn:` section
for the node's OVS bridge, or set `gateway.load-balancer.enabled` to `false`.
[docs/gateway/user.md](../../../docs/gateway/user.md) describes the gateway
configuration.

4. **Deploy gateway1**
   ```bash
   gatewayd --config /etc/trusted-platform/gateway1.example.com.yaml
   ```

5. **Deploy gateway2**
   ```bash
   gatewayd --config /etc/trusted-platform/gateway2.example.com.yaml
   ```

Both gateways carry the same `anycast-ip` (192.0.2.1). Configure your network
to route traffic for it to both, for example with BGP anycast or VRRP.

### Phase 3: Deploy Client Cluster

6. **Deploy client1, client2, client3** (any order)
   ```bash
   platformd --config /etc/trusted-platform/client1.example.com.yaml
   platformd --config /etc/trusted-platform/client2.example.com.yaml
   platformd --config /etc/trusted-platform/client3.example.com.yaml
   ```

## Raft Bootstrap Procedure

### Initial Cluster Formation

The three servers bootstrap the cluster together from one static member list.
Each server's `quicbaas:` section carries:

- the same `join-addresses`, every member as `id=host:port`, itself included:
  `["1=198.51.100.1:63000", "2=198.51.100.2:63000", "3=198.51.100.3:63000"]`;
- the same `deployment-id` and `raft-tls-ca-file`;
- its own `node-id`, `raft-address`, `raft-tls-cert-file` and `raft-tls-key-file`.

Start them in any order; a leader is elected once a quorum is up. The storage
backend stays `pebble`: Raft is engaged by `join-addresses`, and
`storage-backend: raft` is refused. Raft between peers is always mutual TLS,
so provision the certificate, key and CA files before the first start (see
[docs/cluster/user.md](../../../docs/cluster/user.md#configuring-a-cluster)).

### Adding New Nodes

Adding a member to a running cluster is not supported from platform config:
platformd always bootstraps from the static list and never sets go-quicbaas's
join mode.

### Recovering from Failures

**Single Node Failure:**
- Cluster continues operating (quorum maintained with 2/3 nodes)
- Restart failed node; it will automatically rejoin

**Leader Failure:**
- Remaining followers elect new leader automatically
- No manual intervention required

**Quorum Loss (2+ failures):**
- The cluster cannot commit writes until a quorum is back
- Restore at least one more node to regain quorum

## Service Routing

The reverse proxy's routes and backend pools are made through the API, once the
control plane answers. No server's file declares one: platformd refuses a
`proxy:` section. gatewayd terminates the client connections and gets the routes
from the control plane; its listeners belong in its own proxy section, which the
gateway examples do not carry.
[docs/proxy/user.md](../../../docs/proxy/user.md#routes-for-a-server-cluster) has
the `platformctl` commands for the routes of this cluster:

| Route | Hosts | Backends | Authentication |
|---|---|---|---|
| `client-workloads` | `custom.example.com`, `custom.example.internal` | `https://client1.example.internal:9443`, `https://client2.example.internal:9443`, `https://client3.example.internal:9443` | `mtls`, with an IDevID, from the `control-plane` zone |
| `console-serverN`, one per server | `serverN.example.com`, `serverN.example.internal` | `https://serverN.example.internal:8443` | `public`: the console authenticates its own users |

The load balancer section sets a health-check interval of 5 seconds and a
timeout of 3 seconds.

## Monitoring

platformd reports the Raft cluster over its API. Both calls need the
`cluster:read` scope:

```bash
curl -H "Authorization: Bearer $TOKEN" https://server1.example.com:8443/api/v1/cluster/status
curl -H "Authorization: Bearer $TOKEN" https://server1.example.com:8443/api/v1/cluster/nodes
```

They show the leader and the members, not the health of each node.
`platformctl health --detailed` shows the health of the platform's components on
one node.

## Failover Testing

1. Read the current leader from `/api/v1/cluster/status`.
2. Stop the leader node.
3. Read `/api/v1/cluster/status` from another server and confirm it names a new
   leader.
4. Confirm that services continue to operate.

For the gateways, stop gateway1 and confirm that traffic to the VIP continues
through gateway2.

## Configuration Files

| File | Description |
|------|-------------|
| `gateway1.example.com.yaml` | Gateway node 1 |
| `gateway2.example.com.yaml` | Gateway node 2 |
| `server1.example.com.yaml` | Server node 1 (Raft member 1) |
| `server2.example.com.yaml` | Server node 2 (Raft member 2) |
| `server3.example.com.yaml` | Server node 3 (Raft member 3) |
| `client1.example.com.yaml` | Client node 1 (application) |
| `client2.example.com.yaml` | Client node 2 (application) |
| `client3.example.com.yaml` | Client node 3 (application) |
| `docker-compose.yaml` | The eight nodes as development containers |
| `Makefile` | Wraps `docker-compose.yaml`; `make help` lists its targets |
