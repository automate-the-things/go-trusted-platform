# SDN (Software-Defined Networking) Package

> **Status: REFERENCE** · Last verified: 2026-12-23
> Overview of the SDN packages under `pkg/sdn/`.

Pure Go implementation of SDN components for the Trusted Platform.

The SDN drives Open vSwitch over its native protocols, places each port in a
zone VLAN derived from `sdn.environment`, and connects hosts with a VXLAN/EVPN
overlay.

| You want to | Read |
|---|---|
| Turn the SDN on and use it | [user.md](user.md) |
| See every configuration key | [configuration.md](configuration.md) |
| See every API operation and transport | [api.md](api.md) |
| Run the commands | [cli.md](cli.md) |

The policy engine can authorise a port from a device certificate, but no API
transport reaches that code: every port-authentication call is refused
([api.md](api.md#4-port-authentication-and-policy)).

## Package Structure

```
pkg/sdn/
├── arp/         # Pure Go ARP table reader (/proc/net/arp)
├── netlink/     # TAP device and link management
├── openflow/    # Native OpenFlow 1.3 protocol client
├── ovs/         # OVSDB client (RFC 7047) + flow management
├── policy/      # Certificate-based port authorisation engine, port state machine
├── zone/        # Underlay zone vocabulary of the reference network
├── netplan/     # Derives every VLAN and subnet number from sdn.environment
├── ct/          # OVS connection-tracking zone allocation
├── cluster/     # QuicBaaS-backed cluster state management
├── vxlan/       # The local VTEP of the overlay
├── ipsec/       # Host-to-host IPsec on the overlay underlay
├── tunnel/      # GRE/IPIP tunnel lifecycle
├── fabric/      # Physical switch fabric (VLAN/VNI provisioning)
├── fhrp/        # First-hop redundancy speaker (VRRPv3)
├── bgp/         # GoBGP integration (EVPN + Transit)
├── gateway/     # gatewayd: overlay, edge and transit gateway node
│   ├── commands/ # gatewayd CLI commands (serve, version)
│   ├── modes/    # The EVPN overlay mode handler
│   └── services/ # edge, firewall, hostfw, loadbalancer, nat64, perf, vpn
├── overlay/     # Multi-host overlay controller
├── ipam/        # IP Address Management (pool-based allocation)
│   └── backends/ # Storage backends (memory, quicbaas)
└── dhcp/        # DHCP server backed by IPAM pools
```

`gateway/` also holds `anycast/`, `controlplane/`, `ipc/`, `process/`, `proxysvc/`,
`sdkclient/`, `secrets/` and `state/`; see [docs/gateway/](../gateway/).

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                           Policy Engine                             │
│  (pkg/sdn/policy)                                                   │
│  - Port state machine (Unconnected -> Provisioning -> Authorized)   │
│  - Certificate policy extraction                                    │
│  - Flow rule generation                                             │
│  - VLAN management via OVSDB                                        │
└─────────────────┬───────────────────────────────────┬───────────────┘
                  │                                   │
        ┌─────────▼─────────┐               ┌─────────▼─────────┐
        │    OVS Client     │               │    ARP Reader     │
        │  (pkg/sdn/ovs)    │               │  (pkg/sdn/arp)    │
        │  - OVSDB JSON-RPC │               │  - /proc/net/arp  │
        │  - Bridge/Port    │               │  - MAC lookup     │
        └─────────┬─────────┘               └───────────────────┘
                  │
        ┌─────────▼─────────┐
        │  OpenFlow Client  │
        │ (pkg/sdn/openflow)│
        │  - OF 1.3 binary  │
        │  - Flow add/del   │
        └───────────────────┘
```

## Key Design Principles

1. **Pure Go Implementation** - No shell commands, with two exceptions in
   gatewayd: it re-executes itself to supervise its children
   (`gateway/process/launcher.go`), and the NAT64 driver runs the `jool`
   CLI (`gateway/services/nat64/driver.go`)
2. **Native Protocols** - Direct OVSDB JSON-RPC and OpenFlow binary protocols
3. **RFC Compliant** - OVSDB (RFC 7047), OpenFlow 1.3, ACME (RFC 8555)
4. **Hand-rolled core protocol clients** - `pkg/sdn/ovs` (OVSDB JSON-RPC) and `pkg/sdn/openflow` (OpenFlow 1.3 binary) use the standard library only (`ovs` also imports `openflow`), with no protocol library behind them

The stdlib-only property covers those two packages, not the whole SDN subsystem. Elsewhere it uses established libraries rather than reimplementing them:

| Package | Dependency | Why |
|---------|------------|-----|
| `pkg/sdn/bgp` | `osrg/gobgp/v4` | BGP speaker (EVPN + Transit); GoBGP provides the session state machine and route handling — see [docs/bgp/](../bgp/architecture.md) |
| `pkg/sdn/netlink`, `ipsec`, `tunnel`, `fhrp`, `gateway/process` | `vishvananda/netlink` | Kernel netlink socket operations |
| `test/integration/sdn` | `ovn-org/libovsdb` | Independent OVSDB client used as a test oracle against a real switch, so the hand-rolled client is checked against a second implementation rather than against itself |

## Documentation

### Core SDN
- [Architecture](architecture.md) - Design and component overview
- [Configuration](configuration.md) - Configuration reference
- [802.1X Authentication](engineering.md#8021x-port-authentication-in-the-policy-engine) - Port-based authentication
- [Provisioning](provisioning.md) - Device provisioning flow
- [API](api.md) - Every operation on every transport
- [CLI](cli.md) - Verbs and flags
- [CLI Usage](cli-usage.md) - CLI examples by task
- [Engineering](engineering.md) - Internals and design decisions
- [Testing](engineering.md#test-layers-and-targets) - Testing strategy and guidelines

### Multi-Host Networking
- [BGP](../bgp/architecture.md) - BGP speaker (EVPN + Transit)
- [Gateway](../gateway/architecture.md) - Multi-mode gateway nodes
- [Overlay](overlay/README.md) - VXLAN overlay controller
- [IPAM](ipam/README.md) - IP Address Management
- [DHCP](dhcp/architecture.md#who-runs-the-dhcp-server) - DHCP server backed by IPAM pools

## Quick Start

### OVSDB Client

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"

// Create client
client, err := ovs.NewClient("/var/run/openvswitch/db.sock")
if err != nil {
    return err
}

// Connect
ctx := context.Background()
if err := client.Connect(ctx); err != nil {
    return err
}
defer client.Close()

// Create bridge
bridge, err := client.CreateBridge(ctx, "br0")
if err != nil {
    return err
}

// Add port with VLAN
port, err := client.AddPort(ctx, "br0", "eth0")
if err != nil {
    return err
}

// Set port VLAN
err = client.SetPortVLAN(ctx, "eth0", 100)
```

### OpenFlow Client

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"

// Create client
ofClient, err := openflow.NewClient("br0")
if err != nil {
    return err
}

// Connect to bridge management socket
ctx := context.Background()
if err := ofClient.Connect(ctx); err != nil {
    return err
}
defer ofClient.Close()

// Add flow rule
flow := openflow.NewFlowMod(1) // transaction ID
flow.Priority = 100
flow.Match.AddInPort(1)
flow.Match.AddEthType(0x0800) // IPv4
flow.Instructions = append(flow.Instructions,
    openflow.NewInstructionApplyActions(openflow.NewActionOutput(2, 0xffff)))

err = ofClient.AddFlow(ctx, flow)
```

### ARP Lookup

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/arp"

// Create ARP table reader
table := arp.NewTable()

// Lookup MAC address from IP
mac, err := table.LookupMAC("192.0.2.100")
if err != nil {
    // IP not in ARP cache
    return err
}

fmt.Printf("MAC: %s\n", mac.String())
```

### Policy Engine

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"

// client is the connected *ovs.Client from above
controller, err := policy.NewOVSFlowController(client)
if err != nil {
    return err
}

// Create policy engine
config := policy.Config{
    BridgeName:     "br0",
    Decider:        decider, // required: policy.PortDecider
    FlowController: controller,
    PortController: controller,
}

engine, err := policy.NewEngine(config)
if err != nil {
    return err
}

// Set port to provisioning state
err = engine.SetPortState("eth1", policy.PortStateProvisioning)

// Apply production policy
prodPolicy := &policy.PortPolicy{
    TenantID: "tenant-1",
    VLAN:     100,
    ACLs: []policy.ACLRule{
        {
            Priority: 1000,
            Match:    policy.FlowMatch{EthType: 0x0800, IPProto: 6, TCPDst: 443},
            Action:   policy.FlowAction{Type: policy.FlowActionAllow},
        },
    },
}

err = engine.ApplyPolicy("eth1", prodPolicy)
```

## Port States

The policy engine manages eight port states (`pkg/sdn/policy/types.go`):

| State | Zone | Description |
|-------|------|-------------|
| `PortStateUnconnected` | - | No device connected (the zero value) |
| `PortStateProvisioning` | provisioning | Limited access for enrollment |
| `PortStateEnrolled` | provisioning | Enrolled, awaiting activation |
| `PortStateUnauthorized` | - | Not authenticated |
| `PortStateAuthenticating` | - | Authentication in progress |
| `PortStateAuthorized` | the role's port class | Full production access |
| `PortStateQuarantined` | quarantine | Isolated for scanning or remediation |
| `PortStateBlocked` | - | Complete network isolation (DROP) |

## Port State Machine

The allowed transitions (`pkg/sdn/policy/state.go`). Every state except
`Blocked` may also move to `Blocked`.

| From | To |
|------|----|
| `Unconnected` | `Provisioning` |
| `Provisioning` | `Enrolled`, `Unauthorized`, `Authenticating`, `Authorized` |
| `Enrolled` | `Authorized` (client activates), `Provisioning` (re-enroll) |
| `Unauthorized` | `Authenticating`, `Provisioning` |
| `Authenticating` | `Authorized`, `Unauthorized` |
| `Authorized` | `Unauthorized`, `Quarantined` |
| `Quarantined` | `Authorized` (remediated), `Provisioning` (re-enroll) |
| `Blocked` | `Unconnected` (admin reset), `Provisioning` (admin re-enrollment) |

## Integration with Compute

A program that embeds `pkg/compute` can put its virtual machines behind the
SDN's port access control. platformd does not enable it. See [802.1X Network Attachment](../compute/engineering.md#8021x-network-attachment).

## References

- [RFC 7047 - OVSDB Protocol](https://datatracker.ietf.org/doc/html/rfc7047)
- [OpenFlow 1.3 Specification](https://www.opennetworking.org/software-defined-standards/specifications/)
- [IEEE 802.1X-2010](https://standards.ieee.org/standard/802_1X-2010.html)
- [RFC 8555 - ACME Protocol](https://datatracker.ietf.org/doc/html/rfc8555)
