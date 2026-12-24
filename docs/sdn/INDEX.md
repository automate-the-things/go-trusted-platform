# SDN Documentation Index

> **Status: REFERENCE** · Last verified: 2026-12-23
> Overview and index of the SDN documents.

The SDN packages (`pkg/sdn/`) are pure Go. The SDN drives Open vSwitch over its
native protocols, places each port in a zone VLAN derived from
`sdn.environment`, and connects hosts with a VXLAN/EVPN overlay.

The policy engine can authorise a port from a device certificate, but no API
transport reaches that code: every port-authentication call is refused
([api.md](api.md#4-port-authentication-and-policy)).

## Start here

| You want to | Read |
|---|---|
| Turn the SDN on, build networks, find a fault | [user.md](./user.md) |
| Look up a configuration key | [configuration.md](./configuration.md) |
| Look up a command or flag | [cli.md](./cli.md), examples in [cli-usage.md](./cli-usage.md) |
| Look up an API operation on any transport | [api.md](./api.md) |
| Understand the design | [architecture.md](./architecture.md) |
| Change the code | [engineering.md](./engineering.md) (packages, design rules, Go examples), [Test layers and targets](engineering.md#test-layers-and-targets) |

## By component

| Component | Purpose | Documentation |
|-----------|---------|-----------------|
| **Physical fabric** | Port classes and VLANs on the physical switches | [The switch fabric manager](fabric/architecture.md#the-switch-fabric-manager) |
| **Firewall** | Stateful zone firewall and NAT in Open vSwitch | [firewall/README.md](./firewall/README.md) |
| **Gateway node** | gatewayd: overlay, edge and transit services | [docs/gateway/](../gateway/architecture.md) |
| **BGP** | The gateway's BGP speaker (EVPN overlay, transit peering) | [docs/sdn/bgp/](bgp/architecture.md) |
| **DHCP** | The gateway's DHCP server | [Who runs the DHCP server](dhcp/architecture.md#who-runs-the-dhcp-server) |
| **IPAM** | IP address pools and allocations | [ipam/README.md](./ipam/README.md) |
| **Tunnels** | The gateway's tunnels to the transit relays | [tunnel/README.md](./tunnel/README.md) |
| **Overlay** | VXLAN/EVPN networks across hosts | [overlay/README.md](./overlay/README.md) |
| **Port access** | Certificate-based port authentication | [802.1X port authentication in the policy engine](engineering.md#8021x-port-authentication-in-the-policy-engine) |
| **Provisioning** | The network a new device boots in | [provisioning.md](./provisioning.md) |

## By use case

**Physical switches.** [The switch fabric manager](fabric/architecture.md#the-switch-fabric-manager) for the port
classes, [fabric/configuration.md](./fabric/configuration.md) for the schema,
[Go interface](fabric/engineering.md#go-interface) for the Go interfaces,
[Adding a switch driver](fabric/engineering.md#adding-a-switch-driver) for another vendor.

**Firewall.** [firewall/README.md](./firewall/README.md) for the concepts,
[firewall/configuration.md](./firewall/configuration.md) for the keys,
[firewall/architecture.md](./firewall/architecture.md) for the packet pipeline,
[Performance](firewall/architecture.md#performance) for tuning.

**Overlay networks.** [overlay/README.md](./overlay/README.md) for the
concepts, [overlay/configuration.md](./overlay/configuration.md) for the keys,
[overlay/architecture.md](./overlay/architecture.md) for the design,
[overlay/operations.md](./overlay/operations.md) to run it.

**Addresses.** [ipam/README.md](./ipam/README.md),
[ipam/configuration.md](./ipam/configuration.md) and
[ipam/architecture.md](./ipam/architecture.md) for the pools;
[dhcp/configuration.md](./dhcp/configuration.md),
[dhcp/architecture.md](./dhcp/architecture.md),
[Plugins](dhcp/engineering.md#plugins) and
[dhcp/cli-usage.md](./dhcp/cli-usage.md) for DHCP.

**Tunnels.** [tunnel/README.md](./tunnel/README.md) and
[tunnel/configuration.md](./tunnel/configuration.md).

**BGP and the gateway.**
[docs/sdn/bgp/user.md](bgp/user.md) to configure peers,
[docs/gateway/user.md](../gateway/user.md) to configure gatewayd's sections.

**Fast NICs.** [performance/hw-offload.md](./performance/hw-offload.md) for
Open vSwitch hardware offload,
[Validating hardware offload](engineering.md#validating-hardware-offload) for
the validation runbook.

## Configuration examples

platformd reads the `sdn:` section; gatewayd reads the top-level `gateway:`
section. `sdn.gateway` in platformd's configuration does not configure
gatewayd's services.

### Firewall and NAT (gatewayd)

```yaml
gateway:
  firewall:
    enabled: true
    default-policy: deny   # allow or deny: connections no zone rule matched
  nat:
    enabled: true
    external-ip: 203.0.113.10
    port-range-start: 1024
    port-range-end: 65535
    max-sessions: 65536
    internal-cidr: 198.18.100.0/24
```

Inter-zone policy is not configured on the firewall. It is derived from the
zone declarations and their compiled allow/deny matrix. See
[firewall/configuration.md](./firewall/configuration.md).

### Fabric (platformd)

```yaml
sdn:
  environment:
    id: 4                       # every VLAN and subnet derives from this
  fabric:
    switches:
      - id: switch-01
        vendor: cisco-nexus
        mgmt-ip: 192.0.2.250
    ports:
      - {switch-id: switch-01, port: Ethernet1/25, class: hypervisor}
```

The Nexus driver also needs `ssh-key-path` and `known-hosts-path` on each
switch. See [fabric/configuration.md](./fabric/configuration.md).

### Gateway (gatewayd)

```yaml
gateway:
  enabled: true
  node-id: 1                    # unsigned integer

  overlay:
    enabled: true
    local-vtep: 192.0.2.1
```

See [gateway/user.md — Configuring the daemon](../gateway/user.md#configuring-the-daemon).

## API references

| Service | REST | gRPC | QUIC | MCP | Unix |
|---------|------|------|------|-----|------|
| SDN core | [ref](./api.md#12-rest-reference) | [ref](./api.md) | [ref](./api.md) | [ref](./api.md#13-mcp-reference) | [ref](./api.md#1-the-six-transports) |
| Overlay | [ref](overlay/api.md#rest-reference) | [ref](overlay/api.md#grpc-reference) | [ref](overlay/api.md#quic-reference) | [ref](overlay/api.md#mcp-reference) | [ref](overlay/api.md#unix-socket-reference) |
| IPAM | [ref](./ipam/api-reference-rest.md) | [ref](./ipam/api-reference-grpc.md) | [ref](./ipam/api-reference.md#quic) | [ref](./ipam/api-reference.md#mcp) | [ref](./ipam/api-reference-unix.md) |
| Gateway | [ref](../gateway/api.md) | [ref](../gateway/api.md) | [ref](../gateway/api.md) | [ref](../gateway/api.md) | [ref](../gateway/api.md#1-the-six-transports) |
| BGP | [ref](bgp/api.md) | [ref](bgp/api.md) | [ref](bgp/api.md) | [ref](bgp/api.md) | [ref](bgp/api.md#1-the-six-transports) |
| DHCP | No ([Go API only](dhcp/engineering.md#go-service-interface)) | No | No | No | No |
| Fabric | No ([Go API only](fabric/engineering.md#go-interface)) | No | No | No | No |
| Firewall | No | No | No | No | No |

[ipam/api-reference.md](./ipam/api-reference.md) and
[Operations and data types](overlay/api.md#operations-and-data-types) are the overviews of
those two services.

## CLI

```bash
# Gateway node status and modes
platformctl sdn gateway status
platformctl sdn gateway mode set --modes overlay,edge,transit

# BGP status and peers
platformctl sdn gateway bgp status
platformctl sdn gateway bgp peers

# IPAM pools and allocations
platformctl sdn ipam pool list
platformctl sdn ipam allocations

# Network policies
platformctl sdn policy list
```

DHCP has no command group of its own: see
[dhcp/cli-usage.md](./dhcp/cli-usage.md).

## Troubleshooting

| Issue | Read |
|-------|------|
| VLAN not created on a switch | [The switch fabric manager](fabric/architecture.md#the-switch-fabric-manager) |
| Packets dropped between zones | [firewall/README.md](./firewall/README.md) |
| BGP neighbours not coming up | [bgp/user.md](bgp/user.md#7-when-it-does-not-start) |
| Devices get no DHCP address | [dhcp/configuration.md](./dhcp/configuration.md) |
| Overlay segments isolated | [overlay/operations.md](./overlay/operations.md) |
| Anything else in the SDN | [user.md](./user.md#troubleshooting) |
| Anything else in the gateway | [gateway/user.md](../gateway/user.md#troubleshooting) |

## Testing

```bash
make test-pkg PKG=./pkg/sdn/fabric/...      # Unit tests of one package tree
make coverage-sdn                           # SDN coverage
make bench-sdn-gateway                      # Gateway benchmarks
make integration-test-sdn                   # SDN integration suite, in the devcontainer
make integration-test-sdn-full              # Full SDN suite, privileged devcontainer
```

See [Test layers and targets](engineering.md#test-layers-and-targets).

## Related documentation

- [Configuration structure](../daemon/configuration.md#configuration-structure) — the top-level sections
- [Security architecture](../security/architecture.md)
- [Secret schemes](../secrets/config-secret-schemes.md) — `kms://`, `idevid://` and `file://` values
- [Bootstrap](../bootstrap/architecture.md) — how a node initialises
- [Device identity](../tpm/architecture.md#device-identity-idevid-iak-and-ldevid) — the IDevID that identifies a port's device
- [802.1X network attachment](../compute/engineering.md#8021x-network-attachment) — a program that embeds `pkg/compute` can put its virtual machines behind the SDN's port access control; platformd does not enable it

## References

- [RFC 7047 - OVSDB Protocol](https://datatracker.ietf.org/doc/html/rfc7047)
- [OpenFlow 1.3 Specification](https://www.opennetworking.org/software-defined-standards/specifications/)
- [IEEE 802.1X-2010](https://standards.ieee.org/standard/802_1X-2010.html)
- [RFC 8555 - ACME Protocol](https://datatracker.ietf.org/doc/html/rfc8555)
