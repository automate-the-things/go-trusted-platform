# Edge Gateway — CLI

> **Status: NORMATIVE** · Scope: `platformctl sdn gateway` (incl. `lb`, `nat64`, `perf`), `platformctl sdn ipam`, `platformctl proxy`, `gatewayd` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

---

## 1. Where the gateway CLI actually lives

**There is no `platformctl gateway` command group.** The gateway verbs are
subgroups of `sdn`. The full list of top-level commands is in the
[`platformctl` reference](../daemon/cli.md).

| Path | Covers |
|---|---|
| `platformctl sdn gateway` | Status, telemetry snapshot, deprecated mode, BGP |
| `platformctl sdn gateway lb` | Load balancer VIPs |
| `platformctl sdn gateway nat64` | NAT64 translator status |
| `platformctl sdn gateway perf` | Datapath performance |
| `platformctl sdn ipam` | Pools and allocations |
| `platformctl proxy` | The trusted reverse proxy — **this one is top-level** |

`lb`, `nat64` and `perf` are registered only under `sdn gateway`
(`pkg/cli/commands/sdn/gateway.go`). There is no `platformctl sdn lb` and no
`platformctl sdn perf`.

### `gatewayd`

`gatewayd` is the daemon binary (`cmd/gatewayd`), not an administrative CLI. It
runs as a service and its configuration file sets every listener address and the
BGP speaker.

| Command | Purpose |
|---|---|
| `gatewayd serve` | Run the gateway services and supervise their processes |
| `gatewayd service run <process>` | Run one process of the process model; `gatewayd serve` starts it, an operator does not |
| `gatewayd service cleanup <process>` | Remove what a stopped process left in the kernel |
| `gatewayd version` | Print the version |

Flags of every `gatewayd` command. None is required:

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--config` | | string | | Configuration file. Without it, `config.yaml` is searched in `/etc/gatewayd`, `$HOME/.gatewayd` and the working directory |
| `--config-dir` | | string | `/etc/gatewayd` | Configuration directory |
| `--data-dir` | | string | `/var/lib/gatewayd` | Data directory |
| `--debug` | `-d` | bool | `false` | Debug logging |
| `--log-format` | | string | `json` | Log format |
| `--log-level` | | string | `info` | Log level |

`gatewayd service run <process>` takes one argument, a process name:
`datapath`, `hostfw`, `rib`, `wireguard`, `routing`, `proxy`, `edge`, `dhcp`, `pxe`,
`inspection` or `vpn`. The supervisor passes these flags, and also the `--config`, `--data-dir`,
`--log-format` and `--debug` flags it was started with:

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--ipc-socket` | string | | Unix socket the process serves its control API on |
| `--socket-group` | int | `-1` | Group ID that owns the socket |
| `--supervisor-uid` | uint32 | `0` | User ID of the supervisor |
| `--uid` | uint32 | `0` | User ID an unprivileged process drops to |
| `--gid` | uint32 | `0` | Group ID an unprivileged process drops to |

The process exits with an error if it cannot read the configuration file or if it
hosts no enabled service. Every process except `wireguard` reads the file after it
has dropped its privileges, so the service account must be able to read it.

`gatewayd service cleanup <process>` removes what one stopped process left in the
kernel. It runs with the privileges of that process and is safe to run again. An
object that is already gone is no error.

| Process | What the step removes |
|---|---|
| `datapath` | The virtual addresses and the tunnel state its inventories record |
| `rib` | The routes and rules past their deadline. It exits with an error that names the time left while a deadline is still to come |
| `wireguard` | The WireGuard hub interface |
| `vpn` | Every peer it admitted. The `wireguard` process removes them; while that process is down, the step succeeds only when there is no hub interface |

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--ipc-socket` | string | `<process>.sock` in `process.runtime-dir` | Unix socket the process serves its control API on |
| `--uid` | uint32 | `0` | User ID an unprivileged process drops to. `vpn` needs it |
| `--gid` | uint32 | `0` | Group ID an unprivileged process drops to |

The command exits with an error and removes nothing when the process still serves
on its socket or has no clean-up step. Give it the `--config` and `--data-dir` of
the stopped process, because they name the inventories.

`gatewayd` is also a multi-call binary
([`supervisor.md`](supervisor.md#a-the-multi-call-binary)). Run through a link
named `gatewayd-<process>`, it is `gatewayd service run <process>` followed by the
arguments it was given, and `gatewayd-<process> cleanup` is
`gatewayd service cleanup <process>`. A `gatewayd-<name>` that names no process exits with an
error before it reads any configuration.

```bash
gatewayd serve --config /etc/gatewayd/config.yaml
gatewayd service cleanup wireguard --config /etc/gatewayd/config.yaml
gatewayd version
```

### Global flags

Persistent flags of `platformctl`, with the precedence **flag > environment >
config file > default**. Exit codes are in the
[`platformctl` reference](../daemon/cli.md#1-exit-codes-and-output).

| Flag | Short | Type | Default | Environment |
|---|---|---|---|---|
| `--config` | `-c` | string | platform default | `PLATFORMCTL_CONFIG` |
| `--context` | | string | current-context | `PLATFORMCTL_CONTEXT` |
| `--transport` | | string | from context | `PLATFORMCTL_TRANSPORT` (`unix`, `grpc`, `rest`, `quic`, `mcp`, `embedded`) |
| `--server` | | string | from context | `PLATFORMCTL_SERVER` |
| `--server-name` | | string | | `PLATFORMCTL_SERVER_NAME` |
| `--output` | `-o` | string | `table` | `PLATFORMCTL_OUTPUT` |
| `--verbose` | `-v` | bool | `false` | |
| `--no-color` | | bool | `false` | `NO_COLOR` |

---

## 2. `platformctl sdn gateway`

| Path | Purpose |
|---|---|
| `gateway status` | Gateway node status |
| `gateway snapshot` | Telemetry snapshot: sessions, BFD, tunnels, uplinks, filters, NAT, overlay, pipeline |
| `gateway overlay vteps` | List overlay VTEPs admitted by gatewayd |
| `gateway overlay vteps get` | Read one admitted overlay VTEP |
| `gateway mode set` | **Deprecated** — set gateway modes |
| `gateway bgp status` | BGP status |
| `gateway bgp peers` | List BGP peers |
| `gateway bgp announce` | Announce a prefix |
| `gateway bgp withdraw` | Withdraw a prefix |
| `gateway bgp routes` | List announced prefixes |

**`gateway mode set`** takes `--modes <comma-separated>` (required). It drives
the deprecated `GatewayMode` bitmask, which can express only three of the
service sections (`overlay`, `edge`, `transit`). Any other name is refused
before the request is sent. It is retained for compatibility.

**`gateway status` and `gateway mode set` answer "not configured" from
`platformd`.** They read the gateway in the daemon's own process, and the
control plane runs none (`gatewayd` does). The `gateway bgp` verbs answer
the same way, because `platformd` has no BGP speaker. Configure a gateway by
its service sections, not with this verb — see
[architecture.md](architecture.md).

**`gateway bgp`** verbs and flags:
[BGP CLI](../bgp/cli.md).

**`gateway snapshot`** prints what a gateway's services actually programmed.
`--gateway-id <id>` (string, empty by default) reads the report the control plane
holds for that gateway;
without it, the node's own gateway answers. `--all` (bool, default `false`) lists every gateway that
has reported. `--output json|yaml` emits the document instead of the rendered
sections. Sections a gateway does not run are not printed — an absent Tunnels
section means the service is not running, not that it runs with no tunnels. When
the overlay service is running, the snapshot prints the local VTEP, admitted
VTEPs, and ND counters for punted, answered, meter-dropped, queue-dropped and
fell-through packets.

**`gateway overlay vteps`** lists the VTEPs gatewayd currently admits for
decapsulation. Use `--gateway-id <id>` to read a control-plane report for a
specific gateway; without it, the local gateway answers.

**`gateway overlay vteps get <vtep>`** reads one admitted VTEP by IP address.
It uses the same `--gateway-id <id>` selector and returns not found when the
address is not currently admitted.

```bash
platformctl sdn gateway status --output json
platformctl sdn gateway snapshot
platformctl sdn gateway snapshot --gateway-id edge-01-gateway
platformctl sdn gateway snapshot --all --output json
platformctl sdn gateway overlay vteps --gateway-id edge-01-gateway
platformctl sdn gateway overlay vteps get 198.19.255.10 --gateway-id edge-01-gateway
platformctl sdn gateway bgp peers
platformctl sdn gateway bgp announce --prefix 203.0.113.0/24 --next-hop 198.51.100.1
platformctl sdn gateway bgp withdraw --prefix 203.0.113.0/24
platformctl sdn gateway bgp routes
```

---

## 3. `platformctl sdn ipam`

Pools first, then allocations from them.

### `ipam pool`

| Verb | Flags |
|---|---|
| `list` | `--zone` (filter; empty returns all pools) |
| `get` | `--id` (required) |
| `create` | `--id` (optional, generated if omitted), `--name` (required), `--cidr` (required, **immutable**), `--gateway`, `--zone`, `--description`, `--lease-seconds` (`0`, the default, never expires), `--reserved`, `--range-start`, `--range-end` |
| `update` | `--id` (required), `--name`, `--gateway`, `--zone`, `--description`, `--lease-seconds` (`0` never expires), `--reserved`, `--range-start`, `--range-end` |
| `delete` | `--id` (required) |

**`update` changes only the flags you pass.** It reads the pool first and
keeps the value of every flag it was not given. Pass `--zone ""`,
`--description ""` or `--lease-seconds 0` to clear that value. The window flags
are the exception: passing any of them replaces the whole window.

Types: `--lease-seconds` is an int64 and `--reserved` is a list of CIDR prefixes,
repeated or comma-separated. Every other pool flag is a string, empty by default.
`--range-start` and `--range-end` bound the dynamic allocation window, and
`--reserved` names prefixes that are never allocated.

**`--cidr` is immutable.** `update` has no `--cidr` flag, deliberately: changing
a pool's range under live allocations would orphan them. A pool with the wrong
CIDR is replaced, not edited.

`--zone` names an underlay zone such as `control-plane` or `provisioning`
([`../architecture/reference-network.md`](../architecture/reference-network.md)). It
must be a zone that exists. The SDN configuration file is refused when it
declares a pool in an undeclared zone (`ErrPoolZoneUndeclared`).

### `ipam` allocations

| Verb | Flags |
|---|---|
| `allocate` | `--pool-id` (required), `--device-id` (required), `--hostname` (optional) |
| `release` | `--ip` (required) |
| `allocations` | `--pool-id` (filter; empty returns all allocations) |

All of these flags are strings, empty by default.

`--device-id` is required on allocate: an address is allocated **to a device**,
not to nothing. That is what makes the allocation table joinable against the
device registry.

`pool delete` and `release` print a structured result in the selected output
format, like every other `sdn` delete: `{"pool_id": "<id>", "deleted": true}`
and `{"ip": "<ip>", "released": true}`. `--output json` therefore always yields
JSON a script can parse.

```bash
platformctl sdn ipam pool create --name tenant-a --cidr 198.18.20.0/24 \
    --gateway 198.18.20.1 --zone trusted --description "Tenant A workloads"
platformctl sdn ipam allocate --pool-id tenant-a --device-id dev-0f21 --hostname web-01
platformctl sdn ipam allocations --pool-id tenant-a
platformctl sdn ipam release --ip 198.18.20.17
```

---

## 4. `platformctl sdn gateway lb`

| Path | Purpose |
|---|---|
| `lb status` | Load balancer status |
| `lb vip add` | Add a VIP |
| `lb vip get` | Get one VIP with per-backend health |
| `lb vip list` | List VIPs |
| `lb vip remove` | Remove a VIP |
| `lb vip set-backends` | Replace a VIP's backends |

A VIP is identified by protocol, address and port. Every VIP-scoped verb
(`add`, `get`, `remove`, `set-backends`) takes the same three flags; `list` and
`status` take none:

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--protocol` | string | `tcp` | `tcp` or `udp` |
| `--address` | string | | Virtual IPv4 address (required) |
| `--port` | uint16 | | Virtual L4 port (required) |

**`add`** adds `--algorithm` (`hash` or `round-robin`; defaults to the service
algorithm when omitted) and `--backend`, a repeatable `address:port[:weight]`
(required; weight defaults to 1). Both algorithms map to select-group
`dp_hash` balancing; `least-conn` is refused because the OVS datapath cannot
implement it.

**`set-backends`** takes `--backend`, repeatable, and **replaces** the whole
backend set. It is not additive; a `set-backends` with one backend leaves one
backend.

```bash
platformctl sdn gateway lb vip add --protocol tcp --address 203.0.113.10 --port 443 \
    --algorithm round-robin \
    --backend 198.18.20.11:8443:2 --backend 198.18.20.12:8443:1
platformctl sdn gateway lb vip set-backends --protocol tcp --address 203.0.113.10 --port 443 \
    --backend 198.18.20.11:8443 --backend 198.18.20.13:8443
platformctl sdn gateway lb vip get --address 203.0.113.10 --port 443
platformctl sdn gateway lb status
```

## 4a. `platformctl sdn gateway nat64`

| Path | Purpose |
|---|---|
| `nat64 status` | NAT64 translator health |

```
platformctl sdn gateway nat64 status
platformctl sdn gateway nat64 status -o json
```

Reports whether the service is started, whether the kernel instance is
present, the translation prefix and instance name, the live session count,
`pool4` usage, the module version, and the last reconcile error if there was
one. A started service reporting `instance_present: false` means the kernel
instance went away underneath it.

There are no mutating verbs: the translator is configured declaratively in
the `nat64:` section and reconciled, so anything set here would be undone on
the next reconcile.

`platformd` reads the translator from `gatewayd` over the socket that
`gateway.datapath-socket` names in its SDN configuration. Without that key the
command fails with "nat64 translator not configured", and the `lb` verbs fail
with "load balancer not configured".

---

## 5. `platformctl sdn gateway perf`

Datapath performance verification against a live OVS bridge.

| Verb | Purpose |
|---|---|
| `perf flows` | Measure flow-programming throughput |
| `perf datapath` | Read live datapath counters |
| `perf conntrack` | Summarise the connection-tracking table |

| Verb | Flag | Type | Default | Meaning |
|---|---|---|---|---|
| `perf flows` | `--count` | uint32 | `1000` | Flows to install, 1-100000 |
| `perf flows` | `--batch` | bool | `false` | Install all flows behind a single barrier |
| `perf flows` | `--bridge` | string | | Target bridge; empty means the daemon's default bridge |
| `perf datapath` | `--bridge` | string | | Bridge to inspect; empty means the daemon's default bridge |
| `perf conntrack` | `--zone` | int32 | every zone | Conntrack zone, 0-65535 |

**`perf flows` mutates the bridge** and needs `sdn:write`. It installs `--count`
ephemeral drop flows into the dedicated perf table 250 under cookie
`0xF1BE00FF00000000` (`FlowTable` and `FlowCookie`), times the
install, then removes them with one cookie-scoped delete. Table 250 is above
every pipeline table, so the measurement flows never match production traffic.

`perf flows --batch` measures a different thing from `perf flows` without it:
batched installation behind one barrier versus one flow at a time. Compare like
with like.

`perf datapath` reports the flow-cache hit / miss / lost counters, the number
of datapath flows offloaded to hardware, the `hw-offload` setting and the
bridge datapath type. `perf conntrack` reports the total conntrack entry count
and per-zone counts. Both read `ovs-vswitchd` through `ovs-appctl`; without it
they fail rather than report zeros.

```bash
platformctl sdn gateway perf flows --count 1000 --batch --bridge br-tenant-a
platformctl sdn gateway perf datapath --bridge br-tenant-a
platformctl sdn gateway perf conntrack --zone 12
```

---

## 6. `platformctl proxy`

Reverse-proxy configuration management. This group **is** top-level.

| Path | Purpose |
|---|---|
| `proxy status` | Proxy configuration store status |
| `proxy reload` | Bump the proxy config version |
| `proxy zone-matrix` | Show the SDN zone matrix |
| `proxy route add\|get <id>\|update\|delete <id>\|list` | Route operations |
| `proxy pool add\|get <id>\|update\|delete <id>\|list` | Backend pool operations |

`get` and `delete` take the identifier as an argument. `add` and `update` take
flags. `status`, `reload`, `zone-matrix` and `list` take neither.

**`proxy pool add` and `proxy pool update`**:

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--id` | string | | Pool identifier (required) |
| `--backend` | list | | Backend URL, with an optional weight as `URL=WEIGHT`; repeatable (required) |
| `--balancer` | string | | Balancer name; empty means round-robin |
| `--trust-class` | string | | What backend TLS is verified against: `platform` or `bmc` |
| `--mtls-client-cert` | bool | `false` | Present a client certificate to the backends |
| `--max-idle-conns-per-host` | int | `0` | Maximum idle connections for each backend host |
| `--idle-conn-timeout` | duration | `0` | Idle connection timeout, for example `90s` |

**`proxy route add` and `proxy route update`**:

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--id` | string | | Route identifier (required) |
| `--pool` | string | | Backend pool identifier (required) |
| `--auth-mode` | string | | `public`, `mtls`, `token` or `mtls-or-token` (required) |
| `--host` | list | | Exact host to match; repeatable; empty matches any host |
| `--path-prefix` | string | `/` | Path prefix to match; must start with `/` |
| `--require-idevid` | bool | `false` | Require a client certificate backed by an IDevID |
| `--allowed-zone` | list | | SDN zone that may reach this route; repeatable |
| `--backend-zone` | string | | SDN zone of the backend pool |
| `--require-attestation` | bool | `false` | Require fresh workload attestation |
| `--attestation-max-age` | duration | `0` | Maximum accepted attestation age, for example `5m` |
| `--required-scope` | list | | Token scope the caller needs; repeatable |
| `--opa-policy` | string | | OPA policy evaluated for this route |
| `--strip-prefix` | bool | `false` | Remove the matched path prefix before forwarding |
| `--preserve-host` | bool | `false` | Keep the inbound `Host` header |

**`proxy reload` bumps a version; it does not re-read a file.** The proxy
configuration lives in a versioned store, and the reload verb is how consumers
are told a new version exists.

**`proxy zone-matrix`** prints which SDN zones may reach which. It is the join
between proxy routing and network zoning, and it is the first thing to check
when a route is reachable or unreachable in a way the route definition does not
explain.

```bash
platformctl proxy pool add --id web --backend https://web.example.internal:8443=2 \
    --trust-class platform
platformctl proxy route add --id web --host app.example.com --pool web --auth-mode mtls
platformctl proxy route get web
platformctl proxy reload
platformctl proxy zone-matrix
```

Order matters: a route referencing a pool that does not exist fails validation
with `ErrUnknownPoolID`, at configuration time rather than at first request.

---

## 7. Configuration errors you will hit first

The proxy validates before it starts, and refuses several things people expect
to work:

- A non-public route with no auth chain (`ErrAuthChainRequired`).
- A non-public route without server TLS (`ErrTLSRequiredForAuth`).
- A route requiring mTLS or token auth when the chain cannot do it
  (`ErrMTLSAuthNotConfigured`, `ErrTokenAuthNotConfigured`) — the route is **not**
  downgraded to what the chain can do.
- A route path prefix not starting with `/` (`ErrInvalidPathPrefix`).
- A backend URL that is not http or https (`ErrInvalidBackendScheme`).
- A pool with no backends (`ErrNoBackends`).
- A zone extractor without a matrix, or vice versa (`ErrZoneConfigIncomplete`).
