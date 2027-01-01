# Firewall Configuration

> **Status: REFERENCE** · Last verified: 2026-12-27
> The firewall and NAT gateway service configuration.

The firewall and NAT services are config-driven gateway services: each
loads when its section is present with `enabled: true`. Policy itself is
not configured here — it is derived from the
[zones](../../architecture/reference-network.md) of the `sdn:` section and
their compiled allow/deny matrix.

## Firewall

```yaml
gateway:
  firewall:
    enabled: true
    default-policy: deny   # verdict-table miss: allow | deny
    bridge: br-int         # optional; overrides the runtime bridge
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Load the firewall service |
| `default-policy` | string | — (required) | Verdict for connections no matrix rule matched: `allow` continues the pipeline, `deny` drops |
| `bridge` | string | runtime bridge | OVS bridge carrying the conntrack pipeline |

Everything else — which zone may open connections to which, on which
VLANs and subnets — comes from the zone matrix. `gatewayd` reads its zones
from the configuration once, at start, so a zone change takes a restart of
the daemon. Code that embeds the gateway with its own zone providers calls
`Gateway.ReconcileFirewall` to converge the datapath without one.

## NAT

```yaml
gateway:
  uplinks:
    - name: eth0
      mtu: 1500
  nat:
    enabled: true
    external-ip: 203.0.113.10
    port-range-start: 1024
    port-range-end: 65535
    max-sessions: 65536
    internal-cidr: 198.18.100.0/24 # optional: SNAT at service start
    uplink-port: eth0              # optional: defaults to first uplink
    bridge: br-int                 # optional; overrides the runtime bridge
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Load the NAT service |
| `external-ip` | string | — (required) | Public IPv4 address SNAT translates to and DNAT accepts on |
| `port-range-start` / `port-range-end` | uint16 | — (required, non-zero, start < end) | L4 port range SNAT may allocate from |
| `max-sessions` | int | — (required, > 0) | Session ceiling (validation only; the kernel conntrack table enforces capacity) |
| `internal-cidr` | string | empty | IPv4 prefix whose egress is source-NATed at start; empty defers SNAT to `EnableSNAT` |
| `uplink-port` | string | first gateway uplink | OVS port name DNAT ingress matches on |
| `bridge` | string | runtime bridge | OVS bridge carrying the NAT tables |
| `uplinks` | list | empty | One SNAT pool per uplink; validated but not applied, see below |
| `static` | list | empty | 1:1 translations; requires `uplinks`; validated but not applied, see below |

The gateway validates `uplinks` and `static` and checks them against the
NAT64 pools, but does not hand them to the NAT service, which starts with
`external-ip` alone. A `nat` section with `uplinks` and no `external-ip`
passes validation and then fails at start with an invalid external address.

Each `uplinks` entry (`NATUplinkConfig`):

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `name` | string | — (required, unique) | Gateway uplink the pool belongs to |
| `port` | string | `name` | OVS port of the uplink |
| `addresses` | list | — (required) | IPv4 addresses, or inclusive ranges such as `192.0.2.4-192.0.2.5` |
| `port-range-start` / `port-range-end` | uint16 | the NAT-wide range | L4 port range of this pool |
| `destinations` | list | empty | IPv4 prefixes that leave through this uplink |
| `default` | bool | `false` | Uplink for every other destination; the first uplink when none is marked |

Each `static` entry (`NATStaticConfig`):

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `internal` | string | — (required) | Inside IPv4 address |
| `external` | string | — (required) | Public IPv4 address |
| `uplink` | string | the default uplink | Name of the `uplinks` entry that carries `external` |

### SNAT / DNAT at runtime

The running NAT service (obtained via `Gateway.NATService()`) manages
translation rules:

```go
nat, ok := gw.NATService()
// SNAT
err := nat.EnableSNAT(ctx, netip.MustParsePrefix("198.18.100.0/24"))
err  = nat.DisableSNAT(ctx)
// DNAT, tcp: 203.0.113.10:443 → 198.18.100.5:8443
err  = nat.AddDNAT(ctx, "tcp",
        netip.MustParseAddrPort("203.0.113.10:443"),
        netip.MustParseAddrPort("198.18.100.5:8443"))
err  = nat.RemoveDNAT(ctx, "tcp", netip.MustParseAddrPort("203.0.113.10:443"))
```

DNAT protocols are `tcp` and `udp`, and all addresses are IPv4. `AddDNAT`
needs an uplink port and fails with `ErrEmptyUplink` without one. When
platformd manages the gateway, its desired state carries the SNAT prefix and
the DNAT rules, and the gateway makes the running set equal to it.

## Runtime Dependencies

Both services need live infrastructure the config file cannot carry: the
OVS client, the flow controller, and the zone providers. The daemon
injects them via `GatewayConfig.Runtime` (`gateway.GatewayRuntime`, never
serialized). `gatewayd serve` assembles the runtime from its `sdn:`
configuration section (OVSDB socket, bridge, zones, networks; see
[engineering.md §5](../../gateway/engineering.md#5-configuration)); enabling `firewall` or `nat` without
that section fails assembly with `ErrSDNRequiredForService`, and a
`Gateway` without a runtime fails with `ErrRuntimeMissing`.

## Health

```go
fw, ok  := gw.FirewallHealth() // Active, FlowCount, LastReconcile, CTZones
nh, ok  := gw.NATHealth()      // Active, SNATEnabled, DNATRules, CTZone, Uplinks
```

## Inspecting the Datapath

```bash
ovs-ofctl -O OpenFlow13 dump-flows br-int table=20   # gates
ovs-ofctl -O OpenFlow13 dump-flows br-int table=21   # verdicts
ovs-ofctl -O OpenFlow13 dump-flows br-int table=25   # NAT
ovs-appctl dpctl/ct-stats-show                        # conntrack entries
```

Firewall flows carry cookie `0xf1be0001…`, NAT flows `0xf1be0002…`.

## See Also

- [README](./README.md) — overview
- [Architecture](./architecture.md) — table and flow design
- [Performance](architecture.md#performance) — tuning
