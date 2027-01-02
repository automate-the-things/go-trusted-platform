# SDN Architecture

> **Status: NORMATIVE** · Scope: `pkg/sdn/` (excluding `pkg/sdn/gateway/`), `pkg/switch/` · Last verified: 2027-01-01
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> The box diagrams are schematic. The error lists are a selection, not the
> full set.

## The problem

A trusted-computing platform cannot inherit its network's trust model from the
network. A switch port that forwards because a cable is plugged into it makes
every other control — attestation, tenancy, workload admission — conditional on
physical access nobody is checking.

## The shape chosen

**The port is the enforcement point, and a device certificate is what opens
it.** A device presents an IDevID; the control plane validates it, decides the
device's zone, and programs OpenFlow rules that match that decision. Until then
the port is on a provisioning-only path or in quarantine.

Segmentation is layered: **zones** (the trust boundary), **VLANs** (the L2
boundary within a host), and **VXLAN/EVPN** (the L2 boundary across hosts).
Zones are the unit everything else is checked against, which is why most
of the configuration errors ([engineering.md](engineering.md) §3) are about
zones.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **802.1X with EAP and a RADIUS server** | It adds a second identity system, a second credential store and a second failure domain alongside the platform's own device identity. The platform already issues IDevIDs and already knows which device is which; making the network ask a RADIUS server the same question is duplication with a new outage mode. The state machine here validates certificates directly. |
| **Shelling out to `ovs-vsctl` / `ovs-ofctl`** | External command dependencies mean parsing human-oriented output, no typed errors, and a binary that must be present and version-matched on every node. The OVSDB and OpenFlow clients are implemented in Go. |
| **Trusting a VLAN tag as the trust boundary** | A VLAN tag is asserted by whatever is on the wire. A zone carried in an IDevID certificate (`encode_zone_in_cert`) is attested. VLANs remain the *mechanism*; zones are the *decision*. |
| **Letting an unauthenticated port default to a guest VLAN with internet access** | That converts an authentication failure into working connectivity, which is how default-allow gets shipped. An unauthenticated port reaches enrollment and nothing else. |
| **A `blocked` state that ages out** | Auto-recovery from a policy violation means the violation is not enforced, only delayed. Nothing leaves `blocked` on its own; its two exits (reset to `unconnected`, re-enrollment to `provisioning`) are administrative acts. |
| **Validating network configuration lazily** | An inconsistent zone/pool/VLAN graph produces silent cross-zone reachability — traffic going where it should not, with nothing logged. Validation is eager and the subsystem refuses to start. |

## Component boundaries

| Piece | Package | Owner |
|---|---|---|
| OVS / OVSDB client, OpenFlow | `pkg/sdn/ovs`, `pkg/sdn/openflow` | this repo |
| Port authentication state machine, quarantine, zone flows | `pkg/sdn/policy` | this repo |
| IPAM, DHCP | `pkg/sdn/ipam`, `pkg/sdn/dhcp` | this repo |
| Network plan (all numbering), VXLAN, tunnels, overlay | `pkg/sdn/netplan`, `vxlan`, `tunnel`, `overlay` | this repo |
| BGP speaker | `pkg/sdn/bgp` | this repo |
| Fabric, zones, cluster state | `pkg/sdn/fabric`, `zone`, `cluster` | this repo |
| Host networking (TAP devices, links) | `pkg/sdn/netlink` | this repo |
| ARP cache reader, duplicate-address guard | `pkg/sdn/arp` | this repo |
| First-hop redundancy (VRRPv3) | `pkg/sdn/fhrp` | this repo |
| Host-to-host IPsec under the overlay | `pkg/sdn/ipsec` | this repo |
| Connection-tracking zone numbers | `pkg/sdn/ct` | this repo |
| Tenant VRFs, service addresses in a tenant VRF | `pkg/sdn/vrf`, `pkg/sdn/servicevip` | this repo |
| Workload network policy at the instance port | `pkg/sdn/workloadpolicy` | this repo |
| Physical switches | `pkg/switch` | this repo |
| **Edge gateway and reverse proxy** | `pkg/sdn/gateway`, `pkg/proxy` — [`docs/gateway/`](../gateway/) | this repo, separate feature |
| **Device certificates (IDevID) and the CA** | consumed through the quicbaas SDK | **not this repo** |
| **Device identity records and enrollment** | `pkg/device` — [`docs/device/`](../device/) | this repo |
| **Workload admission policy (OPA)** | `pkg/policy/opa` | this repo |

Clients reach this feature through `services/sdn`, `services/overlay` and
`services/switch` in the platform SDK (`sdk/go`).

**Port admission is decided on the platform OPA engine; the port state machine stays in Go.** `pkg/sdn/policy` is the port state machine and enforces the decision; the decision itself (an undeclared zone goes to quarantine, a profile's admission zone must be admissible) is the `sdn_port` Rego policy, asked of `policy.PortDecider` and evaluated by `OPAPortDecider`. In `platformd` the policy store is the decider's source, so a stored `sdn_port` module replaces the embedded one. Neither is a token-authorization decision point.

**The API does not reach the engine yet, so it refuses port authentication.**
The daemon builds the engine for quarantine and enrollment only (`initSDNPolicy`,
`pkg/daemon/commands/quarantine_init.go`), and it has no certificate validator
that checks the chain to the platform anchor and that the certificate is an
IDevID. Until both exist, `SDNService.AuthenticatePort` and `RevokePortAuth`
refuse on every transport with `policy.ErrPortAuthNotEnforced`
(`FailedPrecondition`) and keep no state ([api.md](api.md) §4).

## Data flow — a device joining the network

1. Link comes up. Port state is `unconnected`.
2. The port moves to `provisioning`: flows permit only enrollment traffic.
3. The device enrolls and obtains an IDevID. Port state becomes `enrolled`.
4. The device activates; its certificate is validated and `Engine.ApplyPolicy`
   authorizes the port: from `enrolled` straight to `authorized`, from
   `provisioning` or `unauthorized` through `authenticating`.
5. The zone is decided — from the certificate when `encode_zone_in_cert` is on,
   from configuration otherwise — and `zone_flow_manager` programs the flows
   that put the port in that zone's VLAN.
6. A certificate whose zone does not match the profile, or names a zone the
   node has not declared, puts the port in `quarantined` (the quarantine zone,
   remediable). Zone flows that fail to install leave it `unauthorized`. An
   expired or revoked certificate, or an administrator, makes it `blocked`.

Steps 5 and 6 happen in the datapath. A quarantine that only set a database
field would not be a quarantine.

This flow describes a device attached through the OVS fabric. A device that
enrolls over the management LAN — a worker joining the control plane before
any fabric attach — has no port when enrollment completes: the certificate is
issued on the strength of the validated attestation, and the port state
machine engages when the device later attaches and the fabric learns its
port. The port is the enforcement point; with no port in the fabric there is
nothing to open, and refusing the certificate would enforce nothing.

## Trust boundaries

1. **Device → port.** Crossed by the IDevID certificate. Everything on the
   device side is untrusted until it validates.
2. **Certificate → zone.** With `encode_zone_in_cert`, the zone is inside the
   attested certificate. Without it, the zone comes from configuration keyed on
   something the device asserts — a weaker binding, and a deliberate choice
   somebody made.
3. **Host → host.** Crossed by VXLAN tunnels. The overlay transport network is
   its own segment; a compromised overlay endpoint reaches other endpoints.
4. **Control plane → physical switch.** Crossed by SSH. The switch's own
   credentials are outside the platform's trust chain.
5. **platformd's admission flows → gatewayd's pipeline.** On a bridge the two
   daemons share, platformd's per-port allow rules end in a *terminal*
   (`zoneflows.Terminal`): `normal` on a bridge platformd has to itself, and
   `goto_table:10` (`TerminalGatewayPipeline`) on one whose base pipeline
   gatewayd owns, so admission composes with the gateway's inter-zone
   verdicts instead of bypassing them. The owner is read from the bridge's
   `external_ids` (`zoneflows.TerminalForBridge`; gatewayd writes it from
   `GatewayRuntime.EnsurePipeline`). The hand-off is not active: platformd
   logs the owner and keeps `normal`, because it does not reconcile a change
   of owner; see
   [`docs/gateway/architecture.md`](../gateway/architecture.md).

## What this feature deliberately does not do

- **It does not speak EAP or RADIUS.** Certificate validation is direct.
- **It does not issue certificates.** The CA is reached through the stack.
- **It does not run the edge gateway.** BGP announcement, NAT, DHCP relay at the
  edge, PXE and the reverse proxy are [`docs/gateway/`](../gateway/), even
  though `sdn gateway` is where the CLI puts them.
- **It does not manage physical switches beyond VLANs and ports.** At run time
  it lists ports, reads a port's status and access VLAN, sets the access VLAN,
  and enables or disables a port. Bootstrap can also create the VLANs and set
  the port modes of a declared switch.
- **It does not make workload admission decisions.** That is platform OPA.
- **It does not defend an address it already holds.** The duplicate-address
  guard runs once, before assignment, and refuses a contested address. It is
  not a continuous RFC 5227 conflict-resolution loop. The one address a node
  *does* share with a peer on purpose is a first-hop redundancy address: the
  gateway's VRRPv3 speaker (`pkg/sdn/fhrp`, RFC 5798) holds the segment's
  virtual address on whichever gateway is master, and the guard is told about
  it (`arp.WithSharedAddress`) so a defence from the group's virtual MAC is
  the group answering, not a conflict. Any other MAC on that address is still
  refused.

## Overview

The SDN subsystem provides certificate-based network access control with
OpenFlow for dynamic policy enforcement. All components are implemented in pure
Go without external command dependencies.

It is IDevID-certificate port authentication: there is no EAP exchange and no
RADIUS server anywhere in `pkg/sdn/policy`.

## Component Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│                             Policy Engine                                │
│  (pkg/sdn/policy)                                                        │
│  ┌─────────────────────┐  ┌─────────────────────┐  ┌──────────────────┐  │
│  │ Port State Machine  │  │ Certificate Policy  │  │ Flow Rule        │  │
│  │ - State transitions │  │ - X.509 extraction  │  │ - ACL generation │  │
│  │ - Event handling    │  │ - Tenant ID         │  │ - VLAN rules     │  │
│  └─────────────────────┘  │ - Zone extension    │  │ - DROP rules     │  │
│                           └─────────────────────┘  └──────────────────┘  │
└───────────────┬────────────────────────────┬─────────────────────────────┘
                │                            │
    ┌───────────▼───────────┐      ┌─────────▼─────────┐
    │      OVS Client       │      │    ARP Reader     │
    │   (pkg/sdn/ovs)       │      │  (pkg/sdn/arp)    │
    │                       │      │                   │
    │  ┌─────────────────┐  │      │  Parse entries:   │
    │  │ OVSDB JSON-RPC  │  │      │  203.0.113.1      │
    │  │ - transact      │  │      │  0x1 0x2          │
    │  │ - list_dbs      │  │      │  aa:bb:cc:dd:ee:ff│
    │  │ - get_schema    │  │      │  * eth0           │
    │  └─────────────────┘  │      └───────────────────┘
    │                       │
    │  ┌─────────────────┐  │
    │  │ Bridge Mgmt     │  │
    │  │ - Create/Delete │  │
    │  │ - List          │  │
    │  └─────────────────┘  │
    │                       │
    │  ┌─────────────────┐  │
    │  │ Port Mgmt       │  │
    │  │ - Add/Remove    │  │
    │  │ - VLAN config   │  │
    │  │ - State (up/dn) │  │
    │  └─────────────────┘  │
    └───────────┬───────────┘
                │
    ┌───────────▼───────────┐
    │    OpenFlow Client    │
    │  (pkg/sdn/openflow)   │
    │                       │
    │  ┌─────────────────┐  │
    │  │ OF 1.3 Binary   │  │
    │  │ - Hello         │  │
    │  │ - Features      │  │
    │  │ - FlowMod       │  │
    │  │ - Barrier       │  │
    │  └─────────────────┘  │
    │                       │
    │  ┌─────────────────┐  │
    │  │ Match Fields    │  │
    │  │ - in_port       │  │
    │  │ - eth_dst/src   │  │
    │  │ - ip_dst/src    │  │
    │  │ - tcp/udp_dst   │  │
    │  └─────────────────┘  │
    │                       │
    │  ┌─────────────────┐  │
    │  │ Actions         │  │
    │  │ - output        │  │
    │  │ - set_field     │  │
    │  │ - pop_vlan      │  │
    │  │ - drop          │  │
    │  └─────────────────┘  │
    └───────────────────────┘
```

## Package Details

### pkg/sdn/arp

Pure Go ARP: a table reader, and the duplicate-address detector that guards
bridge addressing. Neither shells out — no `arping`, no `ip`.

The table reader parses `/proc/net/arp` directly without external commands.

```go
// Entry represents an ARP table entry (pkg/sdn/arp/arp.go)
// Parse format: 203.0.113.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0
type Entry struct {
    IPAddress  net.IP
    HWType     string
    Flags      string
    MACAddress net.HardwareAddr
    Mask       string
    Device     string
}
```

Key features:
- Reads real-time ARP cache from kernel
- `LookupMAC` skips incomplete entries (00:00:00:00:00:00); `Entries` returns
  every row
- Thread-safe lookups
- No external dependencies

`DuplicateAddressDetector` is the RFC 5227 probe platformd runs before it
assigns a zone address to its OVS port (`zone<VLAN>`). It opens a raw
`AF_PACKET` socket bound to that port and filtered to the ARP EtherType, sends
three probes (`DefaultProbeCount`, `DefaultProbeInterval` apart) whose
sender protocol address is `0.0.0.0`, and listens a second after each. A reply
or request carrying the probed address from a foreign MAC, or another host's
probe for the same address, is a `ConflictError` naming both hardware
addresses. A probe for an address declared with `WithSharedAddress` is another
member of the group and no conflict.

```go
// ProbeTransport opens probe sessions; the production transport is the raw
// AF_PACKET socket, and tests substitute a fake so no test touches a segment.
type ProbeTransport interface {
    Open(iface string) (ProbeSession, error)
}
```

The interval is fixed rather than randomised as the RFC suggests: platformd
probes a few statically configured addresses once per boot, not a fleet of
clients booting together, so the probe storm the randomisation defends against
cannot arise. See [engineering.md](engineering.md) §5 for what the platform
does with the verdict.

### pkg/sdn/openflow

Native OpenFlow 1.3 protocol implementation over Unix socket.

**Supported Messages:**
- Hello / FeaturesRequest / FeaturesReply
- GetConfig / SetConfig (the handshake sets `miss_send_len` so packet-in works)
- FlowMod (add/modify/delete), GroupMod, MeterMod
- PacketIn / PacketOut
- MultipartRequest/Reply (flow, group and meter statistics)
- BarrierRequest/Reply
- EchoRequest/Reply

**Match Fields:**
- in_port, eth_dst, eth_src, eth_type, vlan_vid
- ip_dst, ip_src (IPv4, optionally masked), ip_proto
- tcp_dst, tcp_src, udp_dst, udp_src
- ct_state, ct_zone, ct_mark, tunnel id and IPv4 source and destination,
  registers

**Actions:**
- output, set_field (VLAN and others), push_vlan, pop_vlan, dec_ttl
- ct, nat, group, meter, tunnel set, register load and move, resubmit
- the goto_table instruction; drop is an empty action list

```go
// Binary message format (big-endian)
type Header struct {
    Version uint8  // 0x04 for OF 1.3
    Type    uint8  // Message type
    Length  uint16 // Total length
    Xid     uint32 // Transaction ID
}
```

### pkg/sdn/ovs

OVSDB client implementing RFC 7047 JSON-RPC 2.0 protocol.

**Operations:**
- Transact (insert, update, delete, mutate, select)
- List databases
- Get schema
- Echo

**Managed Tables:**
- Bridge
- Port
- Interface
- Open_vSwitch

```go
// OVSDB transaction operation (pkg/sdn/ovs/protocol.go)
type Operation struct {
    Op        string                   `json:"op"`
    Table     string                   `json:"table,omitempty"`
    Row       map[string]interface{}   `json:"row,omitempty"`
    Rows      []map[string]interface{} `json:"rows,omitempty"`
    Where     *[][]interface{}         `json:"where,omitempty"`
    Columns   []string                 `json:"columns,omitempty"`
    Mutations [][]interface{}          `json:"mutations,omitempty"`
    Timeout   *uint                    `json:"timeout,omitempty"` // wait: nil omits it, 0 fails at once
    Until     string                   `json:"until,omitempty"`   // wait: "==" or "!="
    UUID      string                   `json:"uuid,omitempty"`
    UUIDName  string                   `json:"uuid-name,omitempty"`
    Comment   string                   `json:"comment,omitempty"`
    Durable   *bool                    `json:"durable,omitempty"`
}
```

### pkg/sdn/netlink

TAP device management using netlink protocol.

- Create/delete TAP devices, with an owner and group (UID/GID) set at creation
- Set link state (up/down)
- MTU configuration

### pkg/sdn/policy

IDevID-certificate port authentication with certificate-based policies. It
has the shape of 802.1X but no EAP exchange and no RADIUS server.

**Port State Machine** (`validateTransition` in `pkg/sdn/policy/state.go`; the full
transition list is in [engineering.md](engineering.md) §2):

```
┌────────────────────────┐
│      Unconnected       │  Port not detected
└───────────┬────────────┘
            │ device connects
┌───────────▼────────────┐
│      Provisioning      │  provisioning zone (VLAN E·100+5):
│                        │  enough to enroll, nothing else
└───────────┬────────────┘
            │ enrollment complete
┌───────────▼────────────┐
│        Enrolled        │  still provisioning, awaiting activation
└───────────┬────────────┘
            │ client activates (ApplyPolicy)
┌───────────▼────────────┐
│       Authorized       │  the certificate's zone, per its flows
└───────────┬────────────┘
            │ zone mismatch / compliance
┌───────────▼────────────┐
│      Quarantined       │  quarantine zone (VLAN E·100+4),
│                        │  back to Authorized after remediation
└────────────────────────┘

Any state ──(cert expired or revoked, admin)──▶ Blocked: drop all traffic,
OVSDB admin down. Blocked leaves only by an admin reset (→ Unconnected) or
re-enrollment (→ Provisioning, Engine.UnblockPort).
```

**Certificate Policy Extraction** (`X509PolicyExtractor`,
`pkg/sdn/policy/certificate.go`):
- Tenant ID: the first `Subject.OrganizationalUnit`. A certificate without one
  is refused with `ErrMissingTenantID`; the Organization and the CommonName are
  not used
- Zone: the network-zone extension (OID `1.3.6.1.4.1.29377.101.21`). Absent,
  the profile decides; a zone the node has not declared is replaced by the
  quarantine zone and reported as `ErrZoneNotDeclared`
- ACL rules: a fixed allow-all default; the certificate is not read for them
- No rate limits

## OVS/OVSDB Integration

```
┌───────────────────┐            ┌─────────────────────┐
│     Platform      │            │    ovsdb-server     │
│   (SDN Client)    │            │                     │
│                   │   Unix     │   ┌─────────────┐   │
│  ┌─────────────┐  │  Socket    │   │ Open_vSwitch│   │
│  │ OVS Client  │──────┬───────────>│ Bridge      │   │
│  └─────────────┘  │   │        │   │ Port        │   │
│                   │   │        │   │ Interface   │   │
└───────────────────┘   │        └───┴─────────────┴───┘
                        │                  │
                        │        ┌─────────▼─────────┐
                        │        │   ovs-vswitchd    │
                        │        │                   │
                        └───────>│  ┌─────────────┐  │
                          Mgmt   │  │  OpenFlow   │  │
                         Socket  │  │  Datapath   │  │
                                 │  └─────────────┘  │
                                 └───────────────────┘
```

### Connection Flow

```
Client                             ovsdb-server
   │                                     │
   │──── Connect (Unix socket) ─────────>│
   │                                     │
   │──── transact [ops...] ─────────────>│
   │<─── [{uuid, rows}, ...] ────────────│
```

## OpenFlow Integration

```
Client                             ovs-vswitchd
   │                                     │
   │──── Connect (<bridge>.mgmt) ───────>│
   │                                     │
   │──── Hello (OF 1.3) ────────────────>│
   │<─── Hello (OF 1.3) ─────────────────│
   │                                     │
   │──── FeaturesRequest ───────────────>│
   │<─── FeaturesReply ──────────────────│
   │                                     │
   │──── GetConfig / SetConfig ─────────>│
   │                                     │
   │──── FlowMod (add flow) ────────────>│
   │──── BarrierRequest ────────────────>│
   │<─── BarrierReply ───────────────────│
```

## TAP/Netlink Integration

```
┌───────────────────┐            ┌───────────────────┐
│     Platform      │            │   Linux Kernel    │
│  (Compute Orch.)  │            │                   │
│                   │  Netlink   │   ┌───────────┐   │
│  ┌─────────────┐  │  Socket    │   │  TAP/TUN  │   │
│  │ TAP Manager │──────┬───────────>│  Driver   │   │
│  └─────────────┘  │   │        │   └───────────┘   │
│                   │   │        │         │         │
└───────────────────┘   │        │   ┌─────▼─────┐   │
                        │        │   │ veth pair │   │
      VM (QEMU)         │        │   └───────────┘   │
   ┌─────────────┐      │        │         │         │
   │ virtio-net  │──────┴────────┼─────────┘         │
   └─────────────┘               │                   │
                                 └───────────────────┘
```

## Thread Safety

The clients and the engine are safe for concurrent use:
- OVSDB client: Single connection; one dispatcher goroutine serializes socket I/O
- OpenFlow client: Atomic transaction IDs, pending response map
- ARP reader: Lock-free reads from /proc filesystem
- Policy engine and state machine: RWMutex

## Error Handling

All packages use typed errors. A selection:

```go
// pkg/sdn/ovs/errors.go
var (
    ErrNotConnected      = errors.New("not connected to OVSDB")
    ErrInvalidSocket     = errors.New("invalid OVSDB socket path")
    ErrBridgeNotFound    = errors.New("bridge not found")
    ErrPortNotFound      = errors.New("port not found")
    ErrTransactionFailed = errors.New("OVSDB transaction failed")
    ErrConnectionFailed  = errors.New("failed to connect to OVSDB")
    ErrConnectionClosed  = errors.New("connection closed")
)

// pkg/sdn/openflow/errors.go
var (
    ErrNotConnected    = errors.New("not connected to OpenFlow switch")
    ErrVersionMismatch = errors.New("OpenFlow version mismatch")
    ErrTimeout         = errors.New("operation timed out")
    ErrSocketPath      = errors.New("invalid socket path")
)

// pkg/sdn/policy/errors.go
var (
    ErrInvalidPortID     = errors.New("invalid port ID")
    ErrInvalidPolicy     = errors.New("invalid policy specification")
    ErrInvalidState      = errors.New("invalid state transition")
    ErrInvalidVLAN       = errors.New("invalid VLAN ID")
    ErrPolicyNotFound    = errors.New("policy not found")
    ErrFlowInstallFailed = errors.New("failed to install flow rule")
    ErrFlowDeleteFailed  = errors.New("failed to delete flow rule")
)
```

## The network plan (`pkg/sdn/netplan`)

Every number the SDN uses is derived in one place. `netplan.New` takes the
environment (`sdn.environment`: number _E_, IPv4 base, ULA `/48`, explicit
overrides) and the resolved zone set, and returns an immutable `Plan`:

| The plan answers | From |
|------------------|------|
| A zone's VLAN, IPv4 and IPv6 subnets, gateway | `E·100+n`, `<base>.E.n.0/24`, `<ula>:<VLAN digits>::/64`, `.1` |
| The zone for a VLAN or an address | reverse lookups over the zones |
| The IPAM pools to seed | one per zone (DHCP range from `.50`) and one per IPAM range |
| The reserved, never-allocatable ranges | gateway HA sync `/31`, host services, every gateway address |
| A port class's VLANs | the zones that are members of the class |
| An overlay network's VNI | `E·100000+n` |
| A tenant VRF's L3VNI, and the platform-services VRF's | `10000000+E·100000+t`, where _t_ is the tenant VRF number, 1 to 99999, and 0 for the platform-services VRF |
| Whether a tenant's own subnet fits its VRF | CheckTenantSubnet: network prefix, IPv4 /30 or wider, IPv6 /64 or wider, unicast across the whole prefix, clear of every zone gateway in both families, the reserved ranges and the service VIP pool |

`sdn.Config.Validate` resolves the zones, validates them and builds the plan;
`Config.Plan()` hands it to the policy engine, the gateway runtime, the
overlay controller, IPAM seeding, the switch fabric and the installer. No
package keeps a VLAN constant, and a component that needs a VLAN without a
plan fails with a typed error rather than guessing.

The lifecycle flow templates per zone (provisioning, quarantine) are in
[configuration.md](configuration.md#per-zone-openflow-templates).

## Tenant VRFs (`pkg/sdn/vrf`)

`vrf.Allocator` gives each tenant one IP-VRF of the network plan. `Attach` takes
the lowest tenant VRF number _t_ that is free, derives the name (`vrf-t<t>`) and
the L3VNI from it, and stores the record before it returns; a tenant that has a
VRF keeps it. With all 99,999 numbers taken it returns `ErrVRFExhausted`.
`Detach` removes the record, and the number is free again.

The records (type `sdn_tenant_vrf`, keyed by the L3VNI) hold the tenant ID, the
name, the number and the L3VNI. platformd keeps them in the system tenant's store
through the quicbaas SDK, so they survive a restart. One allocator makes one
change at a time; two daemons that attach over one store at the same moment are
not coordinated and can choose the same number.

The tenant manager is the only caller: it attaches a VRF when it creates a tenant
and detaches it when it deletes the tenant
([tenant architecture](../tenant/architecture.md)). platformd gives it an
allocator when `sdn.enabled` is set and `sdn.environment` is configured. The
tenant record shows the name and the L3VNI on every transport and in
`platformctl tenant show` ([tenant API](../tenant/api.md)).

**Nothing programs a tenant VRF yet.** The gateway, the overlay, the BGP speaker
and the host bridges do not read these records, so a VRF separates no traffic
today, and suspending a tenant does not change its VRF. `pkg/sdn/servicevip`, the
service addresses inside a tenant VRF, is not wired into platformd.

## Performance Considerations

- One OpenFlow client, and one connection, per bridge
- Related OVSDB operations (e.g., bridge/port/interface creation) are combined into single multi-operation transactions
- ARP lookups are O(n) but table is typically small
- Policy engine caches port states in memory
- Flow rules use priority-based matching for efficiency

## Security Considerations

1. **Unix Socket Authentication** - OVSDB and OpenFlow use Unix sockets
2. **Certificate Validation** - IDevID certificates validated before policy
3. **Flow Rule Isolation** - Each port has isolated flow rules
4. **Zone Segmentation** - The provisioning and quarantine zones are isolated from the production zones
5. **Defense in Depth** - Both OpenFlow DROP and OVSDB admin_state=down for blocking

## Bridges on a host

Every platform host has two OVS bridges, with separate jobs:

```
                 switch trunk (port class gateway / hypervisor)
                                  │
                ┌─────────────────▼─────────────────┐
                │ br-fabric                          │  sdn.ovs.bridge
                │  bond0 (trunk)                     │
                │  host zone ports: fabric VTEP,     │  one internal port per
                │  control-plane, hypervisor, ...    │  zone the host addresses
                └────────────────────────────────────┘
                ┌────────────────────────────────────┐
                │ br-int                              │  compute / qemu bridge
                │  qemu-* (VMs), ctr-* (containers)   │  never carries the trunk
                └────────────────────────────────────┘
```

- **`br-fabric`** carries the physical trunk and the host's own zone
  addresses. For every `network.bonds[].vlans[]` entry `{zone, ipv4-address}`
  platformd creates an OVS internal port named `zone<VLAN>` (`zone406` for
  control-plane in environment 4) on the bond's bridge, tagged with the zone's
  VLAN from the plan, runs the duplicate-address guard and assigns the
  address. The bridge's own interface carries no address: an untagged address
  would land on the trunk's native VLAN, provisioning. The lifecycle and
  matrix flows of the policy engine are programmed here.
- **`br-int`** is the integration bridge for workload ports. Nothing patches
  it to `br-fabric`: workloads reach the network only through the overlay
  (EVPN/VXLAN), never on an underlay VLAN.

## The topology of every host

`GetNetworkTopology` answers for every host of the cluster, whichever host is
asked. The host that is asked reads its own switch at the call. It reads every
other host from the record that host keeps in the system tenant's store
(`pkg/sdn/cluster/topology_dao.go`), one record for each host, replaced whole
at each write and read by the host's cluster node id.

- **When a host writes its record.** `pkg/sdn/topology/publish.go` reads the
  switch every 5 seconds. It writes when a bridge, a port or a tunnel has
  changed, and every 30 seconds with the packet, byte and flow counts. New
  counts alone are not a change. A failed read of the switch writes nothing. A
  failed write is logged and tried again at the next check. The publisher runs
  only when the daemon has a switch and a store, and stops with the daemon.
- **A host that does not answer.** A member of the cluster with no record, or
  with one older than 90 seconds, is listed as `not_answering` with what it
  last had. A host that was never read has no read time. The age is taken from
  the read time in the record, so the clocks of the hosts must agree; a record
  more than 90 seconds in the future counts as `not_answering` too.
- **Links, tenants and pages.** The links are built over all hosts first, and
  the answer is then cut to what the caller may see and to the page. A link
  therefore names both ends when they are on different pages. A tenant sees no
  more of another host than of the one it asks.
- **When the store or the list of members cannot be read**, the call fails
  with `Unavailable`. It never gives a part of the network as the whole.
- **A host in no cluster** is the whole network: it answers from its own
  switch, and writes no record.

### Size and rate of the records

| Figure | Value | From |
|--------|-------|------|
| A record of 4096 ports on 16 bridges and 1024 tunnels | 1.2 MiB | `TestTopologyDAO_SizeOfALargeHostsRecord` |
| The largest value the store takes | 8 MiB, the size of one Raft log entry | `proto.MaxEntrySize` of go-quicraft, applied by go-qrdb as `guardedEntryCeiling` |
| Writes of a quiet cluster of 150 hosts | 5 each second | one write for each host every 30 seconds (`publishInterval`) |

The platform sets no limit on the ports of a host or on the hosts of a
cluster, so 4096 ports and 150 hosts are stated numbers, not maximums. The
quotas on bridges and ports (`pkg/tenant/quotas.go`) are optional and count
for each tenant, not for each host. Changes add to the rate: a host whose
switch changes all the time writes at most once every 5 seconds. A record
too large for the store is a failed write: it is logged, and the other hosts
list that host as `not_answering`.
