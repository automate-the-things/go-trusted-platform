# SDN — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/sdn/` (excluding `pkg/sdn/gateway/`), `pkg/switch/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md). The edge gateway is a separate feature —
> [`docs/gateway/`](../gateway/).

---

## 1. Package layout

`pkg/sdn/` is the largest subsystem in the repository: twenty sub-packages
plus a handful of files at the root.

| Package | Holds |
|---|---|
| `pkg/sdn/ovs` | Open vSwitch / OVSDB client |
| `pkg/sdn/openflow` | OpenFlow protocol and flow programming |
| `pkg/sdn/policy` | **Port authentication state machine**, quarantine, zone flows, enrollment hook |
| `pkg/sdn/ipam` | IP address management |
| `pkg/sdn/dhcp` | DHCP server |
| `pkg/sdn/netplan` | **The network plan**: the only place VLAN IDs, subnets, VNIs, IPAM pools, reserved ranges and port-class VLAN lists are derived |
| `pkg/sdn/vxlan`, `pkg/sdn/tunnel` | Encapsulation |
| `pkg/sdn/overlay` | VXLAN/EVPN overlay control |
| `pkg/sdn/bgp` | BGP speaker (EVPN control plane and prefix announcement) |
| `pkg/sdn/fabric` | Physical switch fabric: switches, peers, LAGs, port classes |
| `pkg/sdn/zone` | Underlay zones: built-ins at fixed offsets, owner-defined zones, policy matrix |
| `pkg/sdn/arp`, `pkg/sdn/ct` | ARP handling (table reader + RFC 5227 duplicate-address detection), connection tracking |
| `pkg/sdn/netlink` | Host networking via netlink (TAP, links, routes) |
| `pkg/sdn/cluster` | Cluster-wide SDN state |
| `pkg/sdn/vrf` | Tenant VRF numbers: an allocator that assigns them within one environment's plan and keeps them in a store |
| `pkg/sdn/fhrp` | VRRPv3 speaker (RFC 5798) for the gateway's shared addresses (§5) |
| `pkg/sdn/ipsec` | IPsec transport control: charon over VICI (§9) |
| `pkg/sdn/gateway` | **Not this feature** — see [`docs/gateway/`](../gateway/) |
| root: `config.go`, `errors.go`, `identity.go`, `networks.go` | Configuration (builds the plan), typed errors, port identity, per-zone flow summaries |

`pkg/switch/` is separate and small: physical switch management — `transport/ssh.go`,
`ssh_manager.go`, `cisco_nexus.go`, `factory.go`, `manager_factory.go`,
`noop.go`, `noop_manager.go`, `memory_manager.go`, `port_name.go`,
`service.go`, `types.go`, `errors.go`.

`pkg/sdn/netlink` is one of the packages `make test` deliberately excludes,
because some of its tests need real host networking. No make target or CI stage
that gates a change runs its tests: see
[Test layers and targets](#test-layers-and-targets).

### Inside `pkg/sdn/ipam` and `pkg/sdn/gateway`

`ipam/backends/` holds the storage backends (memory and quicbaas). `gateway/`
holds `commands/` (the gatewayd commands), `modes/` (the EVPN overlay mode
handler), `services/` (`edge`, `firewall`, `hostfw`, `loadbalancer`, `nat64`,
`perf`, `vpn`), and `anycast/`, `controlplane/`, `ipc/`, `process/`,
`proxysvc/`, `sdkclient/`, `secrets/` and `state/`.

### Design rules and dependencies

- **Pure Go.** The SDN runs no shell commands, with two exceptions in gatewayd:
  it re-executes itself to supervise its children
  (`gateway/process/launcher.go`), and the NAT64 driver runs the `jool` CLI
  (`gateway/services/nat64/driver.go`).
- **Native protocols.** The clients speak OVSDB JSON-RPC (RFC 7047) and the
  OpenFlow 1.3 binary protocol directly.
- **Core clients use the standard library only.** This covers `pkg/sdn/ovs`
  (which also imports `openflow`) and `pkg/sdn/openflow`, not the whole
  subsystem.

Other packages use established libraries:

| Package | Dependency | Why |
|---|---|---|
| `pkg/sdn/bgp` | `osrg/gobgp/v4` | The BGP session state machine and route handling: see [bgp/](bgp/architecture.md) |
| `pkg/sdn/netlink`, `ipsec`, `tunnel`, `fhrp`, `gateway/process` | `vishvananda/netlink` | Kernel netlink socket operations |
| `test/integration/sdn` | `ovn-org/libovsdb` | An independent OVSDB client, used as a test oracle against a real switch |

### Go examples

#### OVSDB Client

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

#### OpenFlow Client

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

#### ARP Lookup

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

#### Policy Engine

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

## 2. The port authentication state machine

This is the feature's core, and the thing most likely to be got wrong.

**It is IDevID-certificate port authentication, not EAP/RADIUS.** A port is
authorised because the device on it presented a valid IDevID certificate, not
because a RADIUS server said so. Nothing in `pkg/sdn/policy` speaks EAP.

`PortState` (`pkg/sdn/policy/types.go`) is an `int` with eight values:

| Constant | `String()` | Meaning |
|---|---|---|
| `PortStateUnconnected` | `unconnected` | Port not yet detected |
| `PortStateProvisioning` | `provisioning` | Limited access, enough to enroll |
| `PortStateEnrolled` | `enrolled` | Device enrolled, awaiting activation |
| `PortStateUnauthorized` | `unauthorized` | Not authenticated |
| `PortStateAuthenticating` | `authenticating` | Authentication in progress |
| `PortStateAuthorized` | `authorized` | Authenticated and authorised |
| `PortStateQuarantined` | `quarantined` | Isolated VLAN for scanning or remediation |
| `PortStateBlocked` | `blocked` | Blocked on policy violation |

A port in `provisioning` or `enrolled` sits in the provisioning zone. An
`authorized` port sits in the zone of its role's port class, and a
`quarantined` port in the quarantine zone. The other states have no zone.

**Transitions are an explicit allowlist**, not free movement
(`validateTransition` in `pkg/sdn/policy/state.go`):

```
unconnected   -> provisioning | blocked
provisioning  -> enrolled | unauthorized | authenticating | authorized | blocked
enrolled      -> authorized | provisioning | blocked
unauthorized  -> authenticating | provisioning | blocked
authenticating-> authorized | unauthorized | blocked
authorized    -> unauthorized | quarantined | blocked
quarantined   -> authorized | provisioning | blocked
blocked       -> unconnected | provisioning
```

Consequences that are easy to miss:

- **Every state can reach `blocked`, and nothing leaves it on its own.**
  `blocked`'s two exits are administrative: the reset to `unconnected`, and
  re-enrollment to `provisioning` (`Engine.UnblockPort`).
- **`enrolled` can return to `provisioning`** — that is the re-enrollment path,
  and it is deliberate. Removing it would make a re-provisioned device
  unrecoverable without physically moving it.
- **Enrollment completion without a registered port is not an error.**
  MAC-to-port mappings exist only for devices that attached through the OVS
  fabric (connect-time registration). A device enrolling over the management
  LAN — a worker joining the control plane before any fabric attach — has no
  port, so the enrollment hook (`pkg/sdn/policy/enrollment_hook.go`) logs a
  WARN, records the pending activation keyed by serial (carrying the device
  MAC), and returns success: the certificate is issued on the validated
  attestation. The state machine engages once the device attaches — the
  connect-time path registers the MAC-to-port mapping and applies the
  provisioning phase — and a later activation resolves the deferred port
  from the MAC. Every failure downstream of a known port (policy engine,
  state transition) still fails closed.

`PortStateUnconnected` is `iota`, so it is the **zero value**. An uninitialised
`PortState` therefore reads as `unconnected`, which is the safe default: a port
nothing knows about carries no authorisation.

## 3. Configuration

`sdn.Config` (`pkg/sdn/config.go`) carries `Enabled`, `Controller`,
`Environment` (a `netplan.Environment`), `Zones`, and the nested `OVSConfig`
(with its `DPDKConfig`), `IPAMConfig` (with its `PoolConfig` list),
`DHCPConfig`, `OverlayConfig`, `GatewayConfig`, `fabric.FabricConfig`,
`IdentityConfig` and `ManagementVPNConfig`. There is
no per-network or per-VLAN configuration: `Validate` resolves the zones,
validates them and derives the plan, which `Config.Plan()` returns.

**`sdn.identity.encode_zone_in_cert` is a trust decision, not a formatting one.** When true,
a device's network zone is carried inside its IDevID certificate, so the zone is
attested rather than asserted at connection time. Turning it off moves zone
assignment to something the device can influence.

### Validation errors — the config fails closed and loudly

| Error | Package | Fires when |
|---|---|---|
| `ErrInvalidConfig`, `ErrInvalidOVSSocket`, `ErrInvalidBridge` | `sdn` | Basic wiring wrong |
| `ErrEnvironmentRequired` | `sdn` | SDN enabled without `environment:` |
| `ErrInvalidPoolName`, `ErrInvalidPoolCIDR`, `ErrDuplicatePoolName` | `sdn` | An explicit IPAM pool malformed |
| `ErrPoolNameReserved`, `ErrPoolOverlap`, `ErrPoolZoneUndeclared` | `sdn` | An explicit pool collides with the plan |
| `ErrManagementVPNUnknownZone` | `sdn` | The VPN names an undeclared zone |
| `ErrIPAMBackendUnconfigured`, `ErrIPAMBackendUnknown` | `sdn` | IPAM backend selection wrong |
| `ErrInvalidTCPolicy`, `ErrTCPolicyWithoutHWOffload`, `ErrDPDKRequiresNetdev` | `sdn` | Datapath combination impossible |
| `ErrBuiltinIdentity`, `ErrOmitRequired`, `ErrOmitUnknown` | `zone` | A built-in zone renumbered, re-classed or omitted when required |
| `ErrEmptyZoneName`, `ErrInvalidZoneName`, `ErrDuplicateZone` | `zone` | A zone name missing, malformed or repeated |
| `ErrOwnerZoneOffset`, `ErrDuplicateOffset`, `ErrOwnerZonePortClass`, `ErrOwnerZoneField`, `ErrReservedZoneName` | `zone` | An owner-defined zone malformed |
| `ErrPrivilegedAccessRequired` | `zone` | A path into control-plane or management without an audited override |
| `ErrLifecycleRoleCount`, `ErrInvalidLifecycleRole`, `ErrUnknownZoneRef` | `zone` | Zone graph inconsistent: a lifecycle role unknown or held by the wrong number of zones, a reference to an undeclared zone |
| `ErrOOBWithInternetIngress`, `ErrOOBAllowTo` | `zone` | A zone both out-of-band and internet-ingress, or the out-of-band zone opening a path to another zone |
| `ErrEnvironmentID`, `ErrBase`, `ErrULA`, `ErrOverride` | `netplan` | Environment inputs malformed |
| `ErrDuplicateVLAN`, `ErrOverlap`, `ErrVLANOutOfRange` | `netplan` | Two zones collide, or a zone lands in the IPAM pool, link-local space or host-services `/64` |

The datapath errors encode hardware constraints in the type system: a
traffic-control policy without hardware offload, and DPDK without a `netdev`
datapath, are configurations the kernel cannot honour. They are rejected at
load, not discovered as packet loss.

**The numbering errors are the ones that will bite on a non-reference site.**
An override moves one zone; it cannot land on another zone's VLAN or subnet,
in the IPAM pool, or in a reserved range. The plan refuses the whole
configuration rather than guessing.

### The terminal of an allow rule

`zoneflows.ZoneFlowConfig.Terminal`, `zoneflows.MatrixRuleConfig.Terminal`,
`policy.ZoneFlowManagerConfig.Terminal` and `policy.Config.Terminal` carry one
value through every compiler that emits an allow rule: the zone templates
(`GeneratorSet.Generate`), the inter-zone matrix (`CompileMatrixRules`) and
the per-port rule generator (`RuleGenerator`). `zoneflows.ApplyTerminal`
rewrites only the bare `normal` terminal (and the `…,normal` suffix of a
`mod_vlan_vid` allow); drops and outputs are never touched, and no match
string changes. `CompileStatefulMatrixRules` ignores it — its rules live
inside the gateway's own pipeline. The bridge `external_ids` keys
(`zoneflows.PipelineOwnerKey`, `PipelineTerminalKey`) and
`zoneflows.TerminalForBridge` are the shared definition both daemons read;
platformd's `pipelineTerminalForBridge` (`pkg/daemon/commands/quarantine_init.go`)
observes the owner and keeps the terminal `normal`: it does not reconcile a
change of owner.

## 4. Invariants

1. **A port's state is authoritative in the control plane, and flows follow
   it.** `zone_flow_manager.go` and `ovs_flow_controller.go` translate state into
   OpenFlow rules. Programming a flow that contradicts port state is a bug, not
   an override.
2. **A quarantined port is on an isolated VLAN, not merely marked.** Quarantine
   is enforced in the datapath (`quarantine.go`, `quarantine_manager.go`); a
   quarantine that only changed a database row would be no quarantine.
3. **Zone membership is decided once, at authorisation.** With
   `encode_zone_in_cert` the zone comes from the certificate; without it, from
   configuration. Either way the device does not choose it.
4. **VLAN, subnet, pool and zone must agree.** The four duplicate/mismatch error
   families exist because an inconsistency here produces silent cross-zone
   reachability — the failure mode segmentation exists to prevent. `subnet6:`
   joins the same uniqueness check and must be an IPv6 prefix.
5. **The zone firewall compiler is dual-stack.** `pkg/sdn/policy/zoneflows`
   emits an IPv6 twin (`dl_type=0x86dd`, `ipv6_dst`) for every IPv4 rule and
   the ICMPv6 neighbor-discovery allowances that pair with ARP; a static test
   (`assertFamilyParity`) fails the build if a rule has no twin. Server
   addresses in the zone templates are rendered in their own family, so an
   IPv6 DNS or ACME server never becomes an invalid `nw_dst`. Details:
   [`firewall/architecture.md`](firewall/architecture.md) §Table 21.
6. **`FlushFlows` is destructive and unconditional.** It has an RPC and a CLI
   verb; there is no per-flow filter on it.
7. **A flow string is encoded completely or refused.** Every service writes
   its flows in the ovs-ofctl grammar. `pkg/sdn/ovs` (`parseMatchString`,
   `parseActions`) encodes them to OpenFlow itself, and an unknown match field
   or action is an error (`unsupported match field` / `unsupported action`),
   never skipped: a skipped field would install a flow broader or weaker than
   written.

   The grammar covers:
   - `regN=V[/M]` matches;
   - `icmp_type`/`icmp_code` (ICMPv6 under `nw_proto=58`);
   - `ipv6_src`/`ipv6_dst` (address or prefix);
   - the protocol keywords (`ip`, `tcp`, `icmp6`, ...);
   - `load:V->NXM_NX_REGn[a..b]`, `resubmit(,T)` and
     `set_field:V->{eth,ip}_{src,dst}`;
   - `vlan_vid=V[/M]`, the raw OXM VLAN_VID: `vlan_vid=0x1000/0x1000`
     matches every tagged frame, which `dl_vlan` cannot say. The NAT64
     hand-off uses it to strip the tag of exactly those frames.

   An unparseable cookie is `ErrInvalidCookie`, never cookie 0. The
   cookie is how a flow's owner deletes it.

   The encodings are pinned against `ovs-ofctl parse-actions`
   (`pkg/sdn/ovs/flow_grammar_test.go`, `pkg/sdn/openflow/nicira_test.go`).
   A flow dump's `table=` and `cookie=V/M` scope the stats request; they are
   not match fields.

## 5. Error semantics and fail-closed paths

Every configuration error in §3 is raised at load and prevents the SDN
subsystem starting. That is the intended behaviour: a partially valid network
policy is worse than none, because it looks like it is working.

At runtime, the fail-closed paths are: an unauthenticated port stays in
`unauthorized` (no default-allow), an unknown zone is refused rather than
mapped to a default, and a failed IDevID validation moves the port toward
`unauthorized`/`blocked` rather than leaving it where it was.

A port the fabric has never seen is not a fail-closed subject: there is no
port to hold closed, so enrollment does not fail on it (§2) — enforcement
attaches when the port appears.

**Bridge addressing fails closed.** `App.initZoneAddresses`
(`pkg/app/sdn.go`) gives each zone address its own internal OVS port,
`zone<VLAN>`, and brings it up. Before it assigns the address it calls
`App.guardBridgeAddress` (`pkg/app/sdn_dad.go`), which probes the segment
for that address: `arp.DuplicateAddressDetector.Check` sends three
RFC 5227 ARP probes on the zone port — sender protocol address
`0.0.0.0`, so no receiver caches the probe itself — and listens one second
after each. A reply, or another host's request, carrying that address from a
MAC that is not ours is a defence, and the address is refused. Another host's
probe for the address is refused the same way, so two hosts that probe at once
do not both take it.

The refusal is narrow by design, and the boundaries matter:

- **A measured conflict fails the address closed, not the daemon.** The
  address is not assigned, the conflict is recorded on the `App`, and the loop
  moves to the next zone address. `initZoneAddresses` still returns nil so bring-up
  continues: a node that is wrong about one address is still worth having on
  its others.
- **An unusable probe fails open, but never silently.** No `CAP_NET_RAW`, an
  interface that is not visible, a non-Linux build — none of these say
  anything about the segment, and refusing an address over a broken diagnostic
  would take a control plane offline for no measured reason. The assignment
  proceeds. The unguarded assignment is *recorded* as a
  `BridgeAddressProbeUnavailable` (port, address, cause) and reported
  degraded, because the one outcome a guard must never produce is a node that
  stopped guarding and still looks healthy.
- **The detector never reports itself.** AF_PACKET sockets see the frames they
  transmit, so a defence whose sender MAC equals the interface's own MAC is
  discarded.
- **There is no opt-out knob; there is a shared-address declaration.** The
  guard is always on. The one protocol the platform runs that deliberately
  shares an address between two stations is the gateway's VRRPv3 speaker
  (`pkg/sdn/fhrp`, RFC 5798). It declares each virtual address to the detector
  with `arp.WithSharedAddress(ip, virtualMAC)`: a defence of that address
  from the group's virtual MAC (`00:00:5e:00:01:{vrid}` / `00:00:5e:00:02:{vrid}`)
  is accepted, a defence from any other MAC is still a `ConflictError`, and
  an undeclared address is guarded exactly as before. Nothing else may
  widen the guard.

The typed errors are `arp.ConflictError` (both hardware addresses, the
interface, and the address) and the `app.ErrBridgeAddressConflict` refusal
wrapped around it, which is the message operators grep for.

Quarantine never degrades silently. Three rules, all enforced:

0. **A present-but-unreadable zone extension is invalid policy input.**
   Only a genuinely absent `OIDTPNetworkZone` extension falls back to the
   profile zone. A malformed extension makes
   `buildPortPolicy` build no policy and return
   `ErrZoneExtensionInvalid` — it never falls open to the trusted policy.

1. **A quarantine policy carries the quarantine VLAN, never the admitted
   one.** On a zone mismatch `buildPortPolicy` sets `VLAN` to the profile's
   failure-network VLAN, or its provisioning VLAN when no failure network is
   declared, and drops the production ACLs. A quarantine VLAN equal to the
   admitted VLAN is `ErrQuarantinePolicyContradiction`; a profile with
   neither VLAN is `ErrQuarantineVLANUnavailable`. Both build no policy, so
   activation fails closed.
2. **The engine's VLAN-direct fallback refuses quarantine-zone policies.**
   `Engine.ApplyPolicy` falls back to a VLAN-direct path when no
   `ZoneFlowManager` is configured (the daemon tolerates its absence). That
   path cannot enforce zone isolation, so a policy declaring the quarantine
   zone (resolved from `Config.Zones` by `LifecycleRoleQuarantine`, default
   `quarantine`) is refused with `ErrZoneEnforcementUnavailable` before any
   state or datapath change. The enrollment hook surfaces it as a hard
   activation failure, not as a successful quarantine. Hook construction
   does not fail on a missing zone manager — that would take the whole
   device service down; the fail-closed belongs at policy application.

Zone cross-check runs only when the hook is built with a `PolicyExtractor`
and the resolved zone set. The production wiring
(`pkg/daemon/commands/sdn_enrollment_init.go`) passes both — the daemon's
resolved zones feed the `X509PolicyExtractor` and the quarantine-zone
resolution — and `TestSDNEnrollmentHookWiring_ZoneMismatchQuarantines`
proves through that exact config that a mismatched certificate zone
quarantines instead of being silently accepted.

**Set port state with rates.** `SDNService.SetPortState` changes the switch in
two steps, because the admin state is an OpenFlow port change and the rates are
an OVSDB transaction. A port coming up gets its rates before its state; a port
going down gets its state before its rates. `ovs.Client.SetPortRates` writes
both rates in one transaction that starts with an OVSDB `wait` for each row it
updates, so a port or interface that is gone leaves neither rate written. The
error of a failed step says which step was applied.

## 6. Physical switches

`pkg/switch/` manages real hardware over SSH. `factory.go` and
`manager_factory.go` select an implementation; `cisco_nexus.go` is the one
vendor implementation; `noop.go`/`noop_manager.go` are the null implementations
used when no physical switch is present and in tests.

The surface is deliberately narrow — five RPCs (`SwitchService` in
`pkg/api/grpc/proto/switch.proto`): `ListPorts`, `GetPortStatus`,
`SetPortVLAN`, `EnablePort`, `DisablePort`. Physical switch management is
VLAN assignment and port enable/disable, nothing more. Do not grow it into a
general switch-configuration API.

## 7. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/sdn/**/*_test.go`, `pkg/switch/*_test.go` | State machine transitions, config validation, flow generation, IPAM allocation |
| Integration | `test/integration/sdn/` | OVS bridges, flows, port auth against a real datapath |
| Unit, real GoBGP | `pkg/sdn/bgp/rtc_dynamic_gobgp_test.go` | RT-Constrain filtering of EVPN routes; dynamic neighbours admitted only from the fabric prefix (§9.4) |
| Integration | `test/integration/ipsec/` (`make integration-test-ipsec`) | musl charon peers in netns, IKEv2 through the go-xkms PKCS#11 module, ESP checked with `ip xfrm` (§9.3) |
| Unit | `pkg/sdn/ipsec/filter_test.go`, `pkg/sdn/ipsec/xfrm_test.go` | the fail-closed floor, eviction and IKE limiter, evaluated in memory against the nftables rules and XFRM policies the package writes (§9.3) |

`pkg/sdn/netlink` is excluded from `make test`, and `make integration-test` does
not run it either: run it with `make test-pkg PKG=./pkg/sdn/netlink/`.
`noop.go` in `pkg/switch/` is the fixture that lets switch-dependent paths run
without hardware.

BGP routing policy is tested against two real GoBGP speakers peered over
loopback in the same process (`pkg/sdn/bgp/policy_session_test.go`), not
against the mock server. A mock accepts whatever policy it is handed, which is
how a per-peer policy GoBGP never applies can pass every test. The
session tests assert what each speaker's RIB and adjacency tables actually hold:
an out-of-allowlist route is present in Adj-RIB-In and absent from the RIB, and
an out-of-allowlist export is absent from Adj-RIB-Out and from the peer, for an
eBGP ipv4/ipv6 unicast session and an iBGP l2vpn-evpn session. The same file
proves the EVPN prefix limit: 1500 EVPN routes hold the session, and a peer
over its configured `max-evpn-prefixes` loses it. Each session comes up in
about two seconds (GoBGP's minimum connect retry); waits poll the real
condition with a bound.

BGP peer health is tested by calling `PeerManager.checkPeerHealth` directly:
what the subtests assert is what a health check does to a peer, which is a
property of the check and not of how many checks fit inside a wall-clock window.
One subtest
still runs the monitor to pin that the ticker performs checks at all; it
advances on `GetPeerState` calls observed through the mock speaker, so the
interval only sets how fast they arrive. `StopHealthMonitor` joins the monitor
goroutine, so the post-stop read is not a race.

## 8. Observability

`CertificateMonitor` (`pkg/sdn/policy/monitor.go`) rechecks the certificates of
ports that hold a policy, and blocks a port whose certificate has expired or was
revoked. It runs when the engine is built with `EnableMonitoring`. Flow logs stream over gRPC as
`SDNService.StreamFlowLogs` — the only streaming RPC in the SDN service, and
the right tool when you need to see what the datapath is actually doing rather
than what the control plane believes.

`platformctl sdn port stats <port-id>` and `sdn gateway perf` surface counters;
`sdn gateway perf conntrack` and `sdn gateway perf datapath` reach the
connection-tracking and datapath statistics.

The guard has two reportable outcomes, and they are not interchangeable. A
**refused address** is not on the wire and something is broken now. An
**unprobed address** is on the wire and may be perfectly fine, but nothing
checked it.

| Signal | Where | Lifetime |
|---|---|---|
| Log line — the `sdn: refusing to assign …` refusal, with `bridge`, `address`, `local_mac`, `responder_mac` | platformd bring-up log | the log |
| Log line — `SDN: duplicate-address probe unavailable, assigning address unguarded`, with `bridge`, `address`, `error` | platformd bring-up log | the log |
| Platform event — type `EVENT_TYPE_ERROR`, severity `CRITICAL`, source `sdn.addressing`, both MACs in metadata. Refusals only: an unprobed address is not an incident, it is missing evidence | `PlatformDaemon.StreamEvents` | delivered to whoever is streaming when the daemon starts |
| Health component `sdn-addressing` — `degraded`, message prefixed `address-conflict`, one `conflicts` detail entry per refused address | every health transport | until the node restarts with the addressing fixed |
| Health component `sdn-addressing` — `degraded`, message prefixed `probe-unavailable`, one `probe_unavailable` detail entry per unprobed address carrying the cause | every health transport | until the node restarts with the probe working |

When both are present the component reports both, refusal first, because it is
the one with a live consequence. `conflict_count` and
`probe_unavailable_count` are always in the details, including on a healthy
node, so a consumer can distinguish "nothing to report" from "not reported".

The health component is the durable signal. The guard runs once, inside App
bring-up, before any transport is listening, so the event is replayed when the
daemon wires its event stream and a client that connects later will not see
it — but it can read the component at any time.

## 9. IPsec transport: the build and what was measured

The overlay's IPsec transport rests on four things:

- a strongSwan build the platform owns;
- charon signing with keys held behind the go-xkms PKCS#11 module;
- GoBGP features the route reflectors need;
- kernels that carry the datapath.

Tests pin what this section states. The control path is `pkg/sdn/ipsec`, over
VICI. platformd starts it (`startOverlay`,
`pkg/api/daemon/overlay_ipsec.go`) when `overlay.ipsec.enabled` is set, and
gatewayd uses it for its overlay (`ipsec.NewEVPNService`).

### 9.1 The strongSwan build

`build/docker/strongswan-builder` produces `trusted-platform-strongswan`: charon
(IKEv2 only) and swanctl, strongSwan **6.0.7**, built for Alpine 3.22 (musl) on
amd64 and arm64 and packaged as signed apks with an OpenRC service.
`make strongswan-build | strongswan-verify | strongswan-clean`; the builder's
README carries the detail.

- **Source.** The tarball must have a good signature by the strongSwan release
  key *and* the pinned SHA-256. gpgv accepts any key in its keyring, so the
  `VALIDSIG` primary-key fingerprint is also compared with the pin
  (`948F158A4E76A27BF3D07532DF42C170B34DBA77`).
- **Plugins.** `openssl pkcs11 vici counters nonce kernel-netlink socket-default
  pem revocation constraints updown`, built with `--disable-defaults
  --disable-ikev1`.
  - The package step fails if any other plugin is installed.
  - `openssl`, `pkcs11` and `vici` carry crypto, keys and control. The rest
    are the infrastructure charon cannot run
    without: `nonce` (IKE nonces), `kernel-netlink` (XFRM), `socket-default`
    (UDP 500/4500), `pem`, `revocation` (CRL checks, for
    `revocation=strict`), `constraints` (the tunnel CA's name constraints)
    and `updown` (the per-CHILD_SA script hook).
  - `counters` is forced on by configure whenever `vici` is enabled.
  - There is deliberately no `x509` plugin. The openssl plugin decodes X.509
    certificates and CRLs (`CERT_DECODE` for `CERT_X509`/`CERT_X509_CRL`).
    The suite asserts that certificates load and that no X.509/CRL decoder
    is missing. OCSP and attribute certificates are not decodable, and the
    platform's push-CRL revocation needs neither.
  - PSK authentication lives in charon's core and cannot be compiled out, so
    connections must say `auth = pubkey`.
- **Privilege.** charon is built `--with-user=strongswan --with-group=strongswan
  --with-capabilities=libcap`. It starts as root, then runs as `strongswan`
  with `CapEff=0x1000` (`CAP_NET_ADMIN` only), as the suite measures. The vici
  plugin creates the socket as `strongswan` (0660); the packaged service
  re-owns it to the platform user at 0600 (§9.6).
- **Plugin load order.** charon loads its plugins, the PKCS#11 provider
  included, *before* it drops root. A provider that authenticates its caller
  at `C_Initialize` therefore sees uid 0. The node-local xkms server's
  SO_PEERCRED check must allow for this, or authenticate per
  session.
- **ML-KEM.** Alpine 3.22's OpenSSL provides ML-KEM-768 through the openssl
  plugin. The suite negotiates
  `AES_GCM_16_256/PRF_HMAC_SHA2_384/ECP_384/KE1_ML_KEM_768` (RFC 9370 hybrid)
  for IKE and `aes256gcm16-ecp384-ke1_mlkem768-esn` for the CHILD_SA. No `ml`
  plugin is needed.
- **arm64.** The arm64 apk builds natively under binfmt/qemu-user. That
  requires the qemu that `make binfmt` registers (`tonistiigi/binfmt`,
  qemu 10.2.3, pinned by digest). Under qemu 7.2
  (`multiarch/qemu-user-static`), Alpine's gcc 14 segfaulted in `cc1`
  and `collect2` on two consecutive builds.

### 9.2 PKCS#11 on musl: the module cannot be loaded in-process

**Result:** charon cannot dlopen the go-xkms module on musl, on either arch, and
neither can a musl `p11-kit server`. The working path is charon →
`p11-kit-client.so` → a p11-kit **0.26** server running under **glibc** that
hosts the module.

What was measured, with the module built from go-xkms v0.17.0-alpha (what
go.mod resolves) and from main, `-buildmode=c-shared`, Go 1.27, against Alpine
3.22 musl 1.2.5:

| Attempt | amd64 | arm64 (qemu-user) |
|---|---|---|
| `dlopen` from a C program | refused: `initial-exec TLS resolves to dynamic definition` (musl then segfaults formatting that error for the module) | SIGSEGV inside `dlopen` |
| Loaded at start-up (`LD_PRELOAD`), so the TLS check passes | the Go runtime crashes in `runtime.sysargs` (argc garbage, argv nil) for one library; another happened to start | loads, then crashes on the first Go call |
| `p11-kit server` (musl) hosting the module | the per-connection `p11-kit-remote` child dies with SIGSEGV | not run; same loader |
| `p11-kit server` (glibc) hosting the module, charon on musl loading `p11-kit-client.so` | **works**: IKEv2 established, ESP installed (§9.3) | **works**: IKEv2 established, ESP installed, in an aarch64 VM (§9.3) |

The cause is two independent properties of a gc-toolchain c-shared object,
neither of which the platform can change:

- **Initial-exec TLS.** The Go runtime reaches its `g` through initial-exec
  TLS: `R_X86_64_TPOFF64` with `DF_STATIC_TLS` on amd64,
  `R_AARCH64_TLS_TPREL64` on arm64. musl reserves no surplus static TLS, so
  it satisfies those relocations only for objects loaded at program start.
- **Missing argc/argv.** musl calls `DT_INIT_ARRAY` entries with no
  arguments, while Go's c-shared `rt0` reads argc, argv and envp from them,
  as glibc passes.

Both are golang/go#13492. Preloading avoids the first only by
relying on undefined register contents for the second, so it is not an option.

A musl `p11-kit server` hosting the module does not work either: it is a musl
process that dlopens the module. It works only when the server is a glibc
process. The platform packages that host as a glibc root filesystem beside the musl userland (§9.6). charon's side
is `pkcs11 { modules { xkms { path = /usr/lib/pkcs11/p11-kit-client.so } } }`,
plus `P11_KIT_SERVER_ADDRESS` in `/etc/conf.d/charon`.

That path needs three things for a working IKE_AUTH:

1. **p11-kit RPC versions must match (≥ 0.26 on both ends).** Alpine 3.22's
   client is 0.26.2. Against a 0.24.1 (Debian bookworm) or 0.25.5 (trixie)
   server it does not fail; it silently corrupts byte-array attributes:
   `CKA_ID 01` arrives as `01000000`, labels disappear and key usage becomes
   `none`. 0.26.2 (Ubuntu 26.04) and 0.26.5 (sid) servers are correct. The
   module host is Ubuntu 26.04 for this reason, and §9.6 enforces the pin.
2. **The go-xkms module must accept `C_Initialize` again after
   `C_Finalize`.** p11-kit's server initializes, finalizes and initializes
   every provider. Before go-xkms v0.48.0-alpha the second `C_Initialize`
   returns `CKR_DEVICE_ERROR` in offline mode.
3. **The go-xkms module must sign raw `CKM_ECDSA`.** strongSwan's pkcs11
   plugin hashes locally and always signs with raw `CKM_ECDSA`, and Go 1.27's
   `ecdsa.PrivateKey.Sign` refuses `crypto.Hash(0)`. Before go-xkms
   v0.48.0-alpha, IKE_AUTH fails with `C_Sign() failed: FUNCTION_FAILED`.

The suite builds the module from `IPSEC_XKMS_VERSION`, go-xkms
**v0.48.0-alpha**, the first release with both fixes. In that release the raw
`NONE` ECDSA path infers the digest's hash from its length:
28, 32, 48 or 64 bytes, which covers strongSwan's SHA-2 digests. The go-xkms
that go.mod resolves (v0.17.0-alpha) predates both fixes.

**Also observed:** `pkcs11-tool --keypairgen` leaves the token's private key
`extractable`. A sign-only IKE key should be created non-extractable.

**TPM2 vs software.** The suite's token is the module's offline (embedded)
mode: a software key store, sealed under the user PIN (`passphrase`). Offline
mode has no TPM2 backend, so the suite does not test a TPM2-held IKE key.

### 9.3 The ipsec integration suite

`make integration-test-ipsec` (devcontainer, `test/integration/ipsec/`) builds
the apks (charon and the module host, §9.6) and two Alpine root filesystems with
the apks installed through apk (with their signatures checked). Each peer runs in
its own network namespace with charon and the module host started by the
packaged OpenRC services, and has its own token:

1. The P-256 IKE key is generated **on the token** through
   `p11-kit-client.so`, the same path charon uses.
2. The public key is certified by a test CA, with the fabric address as the
   only SAN and EKU `id-kp-ipsecIKE`.
3. charon loads the private key from the token (`load-token`).

| Test | Proves |
|---|---|
| `TestESPTransportThroughPKCS11Module` | <ul><li>both peers sign IKE_AUTH with the token key (`ECDSA_WITH_SHA*_DER`) and verify each other</li><li>the IKE SA uses the ML-KEM-768 hybrid</li><li>`ip xfrm state` holds one inbound and one outbound transport-mode `rfc4106(gcm(aes))` SA with a 16-byte ICV, ESN and `replay_window 1024`</li><li>the SPIs agree crosswise and a ping is carried by the SAs (packet counters)</li><li>the policies require ESP</li><li>charon runs as `strongswan` with `CAP_NET_ADMIN` only, and the VICI socket is mode 0600 owned by the platform user; the p11-kit socket is mode 0660, group `strongswan`</li></ul> |
| `TestUntrustedPeerIsRefused` | a peer certified by another CA is refused (`AUTHENTICATION_FAILED`) and no SA reaches the kernel |
| `TestSuiteInARM64VM` | the two tests above, cross-compiled for arm64, pass inside an aarch64 VM (`qemu-system-aarch64`, TCG, Alpine `linux-virt` 6.12): arm64 charon, arm64 p11-kit-client, arm64 module host, real aarch64 XFRM |

The [fail-closed floor](overlay/architecture.md#fail-closed-floor) is checked in
`pkg/sdn/ipsec`'s unit suite, in memory: `TestFilterFailsClosed` and
`TestBlockPolicyLeavesNoCleartextPath` run VXLAN, BGP and routed ESP through each
half of the floor; `TestFilterEvictionOfALivePeer` drops an evicted peer's ESP
(in and out) and IKE ahead of the accepts and admits them again once the
eviction is lifted; `TestFilterIKERateLimitFullMeter` drops IKE from a new
source with the meter full while a metered source is still admitted.

**Why a VM for arm64.** qemu-user cannot stand in for it, and a qemu upgrade
does not change that:

- qemu's linux-user mode refuses `NETLINK_XFRM` sockets with
  `EPROTONOSUPPORT`, measured on 7.2 and on 10.2.3.
- It also answers route-rule writes on `NETLINK_ROUTE` with `Not supported`.
- charon's `kernel-ipsec` feature is a critical dependency of libcharon, so an
  arm64 charon under binfmt aborts at start-up (`initialization failed -
  aborting charon`). It does get as far as loading `p11-kit-client.so` and
  listing the go-xkms token's mechanisms over the RPC.

So the suite cross-compiles itself for arm64 and runs inside a VM:

- **Kernel.** Alpine's `vmlinuz-virt` is an EFI zboot image, which qemu
  7.2's `-kernel` cannot load. The VM's Dockerfile extracts the raw `Image`
  from the zboot header.
- **Inputs.** The tarballs reach the VM as read-only virtio disks and the
  test binary over 9p.
- **CPU model.** `cortex-a72`, because `-cpu max` emulates pointer
  authentication slowly enough to make unpacking the module host take
  110 s instead of 9 s.

The suite container runs with `--init`. supervise-daemon's `--stop` waits for
the supervisor's PID to disappear, and with `go test` as PID 1 the exited
supervisor stays a zombie, so `rc-service charon stop` never returns.

### 9.4 GoBGP: RT-Constrain and prefix-restricted dynamic neighbours

**Result:** both are supported by `github.com/osrg/gobgp/v4` v4.9.0 for
l2vpn-evpn, as the real-GoBGP tests in `pkg/sdn/bgp/rtc_dynamic_gobgp_test.go`
demonstrate.

- **RT-Constrain (RFC 4684) filters EVPN routes per peer.**
  - Once a peer has negotiated RTC, every non-RTC path to it is dropped unless
    one of its route targets matches that peer's membership.
  - EVPN is in the route-target index (`isVPNFamily` in
    GoBGP). A new membership re-advertises
    the matching EVPN routes.
  - Membership is reflected to route-reflector clients.
  - A VTEP originates its membership in the global RIB with `AddPath` of
    `NewRouteTargetMembershipNLRI`, with no GoBGP VRFs.
  - `TestRealGoBGP_RTConstrainFiltersEVPN`: a reflector with clients A, B
    and C. B, which joined only RT 100, never receives A's RT 200 route,
    while C, which joined RT 200, does. B receives it once it joins.
- **Dynamic neighbours.**
  - An incoming session with no configured neighbour is matched to the
    longest dynamic-neighbour prefix. It is built from
    the peer group's configuration, including families, RR client, policy
    and BFD.
  - Anything else is accepted and then closed before a byte is sent.
  - `TestRealGoBGP_DynamicNeighborsAdmitOnlyTheFabric`: a VTEP inside
    `127.0.0.0/29` establishes EVPN with a reflector that has no configured
    neighbours, and an address outside the prefix gets EOF with zero bytes.
- **Gaps** to design around:
  - `ListPeer` reports a dynamic peer's address only in
    `State.NeighborAddress` (`Conf` stays zero).
  - Dynamic prefixes are ordered by comparing masks as strings, so keep one
    fabric prefix per family.
  - A refused speaker produces no FSM event.
  - Admission is by source address alone. Per-neighbour checks
    (certificate SAN equals session address, allowed RTs and VNIs) are the
    platform's to add.
  - **One speaker per process, or start them all before any peers.** GoBGP
    keeps its route-selection options in package variables
    (`table.SelectionOptions`, `table.UseMultiplePaths`). `StartBgp` writes
    them and every server's FSM reads them. A second `BgpServer` started in the same
    process while the first has a session up is a data race. Its options would also silently
    replace the first's. A node that runs an RR and a VTEP speaker in one
    platformd must therefore give both the same options and start both
    before either peers.

### 9.5 Kernel configuration

**The check.** `build/docker/kernel-config/platform-required.config` holds the
required options:

- **datapath:** `OPENVSWITCH`, `OPENVSWITCH_VXLAN`, `VXLAN`
- **IPsec:** `INET_ESP`, `INET6_ESP`, `XFRM_USER`, `CRYPTO_GCM`
- **conntrack and NAT:** `NF_CONNTRACK`, `NF_CONNTRACK_ZONES`, `NF_NAT`,
  `NF_NAT_OVS`, `NF_CT_PROTO_SCTP`
- **VRF:** `NET_VRF`
- **vsock:** `VSOCKETS`, `VIRTIO_VSOCKETS`, `VHOST_VSOCK`
- **hardening:** `MODULE_SIG_FORCE`, `SECURITY_LOCKDOWN_LSM`, `IMA_APPRAISE`,
  `SCHED_CORE`, `CRYPTO_FIPS` and the DRBGs
- **shared files:** `FUSE_FS`, because a share is mounted through `/dev/fuse`
  on a node and inside a guest

It also lists the dependencies those options need to survive `olddefconfig`.

`require-config.sh` beside it is the one check both kernel builders run. The
fips kernel (x86_64) and the virt kernel (arm64) bake it in through a BuildKit
named context, so `pkg/iso` and `pkg/diskimage/virtkernel` invocations get it
too. A dropped option fails the build with exit 3, and
`pkg/diskimage/virtkernel/requireconfig_test.go` tests the check.
`make -C build/docker/<builder> config-check` runs the configuration step
alone. `NET_VRF` needs `IP_ADVANCED_ROUTER`, `IP_MULTIPLE_TABLES`,
`IPV6_MULTIPLE_TABLES` and `NET_L3_MASTER_DEV`.

**Kconfig findings:**

- SCTP NAT has no symbol of its own. `nf_nat_proto.c` rewrites SCTP under
  `CONFIG_NF_CT_PROTO_SCTP`.
- `NF_NAT_OVS` is selected by `OPENVSWITCH` when `NF_NAT` is on.
- `IMA_APPRAISE` needs `IMA`, `INTEGRITY` and `SECURITY`.
- `SCHED_CORE` needs `SCHED_SMT`.
- `CRYPTO_FIPS` needs `CRYPTO_MANAGER_DISABLE_TESTS` unset (it defaults to
  y in 6.12) and `MODULE_SIG`.
- Built in is not switched on: IMA appraisal needs a policy, lockdown a
  mode, FIPS `fips=1`.

**Alpine's kernels** (`make kernel-config-check-alpine`, y or m accepted):

| Kernel | Missing |
|---|---|
| `linux-lts` 6.12.111, x86_64 and aarch64 | `MODULE_SIG_FORCE`, `INTEGRITY`, `IMA`, `IMA_APPRAISE`, `CRYPTO_DRBG_HASH`, `CRYPTO_DRBG_CTR`, `CRYPTO_FIPS`, and `CRYPTO_MANAGER_DISABLE_TESTS` is set |
| `linux-rpi` 6.12.85, aarch64 | the same, except `INTEGRITY` is present; also `VIRTIO_VSOCKETS`, `MODULE_SIG`, `SECURITY_LOCKDOWN_LSM`, `SCHED_SMT`, `SCHED_CORE` |

Every datapath, IPsec, conntrack/NAT, VRF and vsock option is in both
`linux-lts` builds, so the overlay itself runs on Alpine's kernels; what they
lack is the hardening.

- FIPS nodes already boot the fips kernel.
- On `linux-lts`, `module.sig_enforce=1` stands in for `MODULE_SIG_FORCE`,
  but there is no IMA.
- `linux-rpi` has no module signing, lockdown or core scheduling. A Pi that
  needs them needs a platform-built kernel, as the virt kernel already is
  for the QEMU stand-in.

### 9.6 Packaging on a node

Two apks and their OpenRC subpackages, built by one `abuild` run in
`build/docker/strongswan-builder` into one signed repository per architecture:

| Package | Carries |
|---|---|
| `trusted-platform-strongswan` | charon, swanctl, `strongswan.d/trusted-platform.conf` and `strongswan.d/charon/pkcs11.conf`; depends on `p11-kit-server>=0.26` for `p11-kit-client.so` |
| `trusted-platform-strongswan-openrc` | the `charon` service and `/etc/conf.d/charon` |
| `trusted-platform-p11-host` | the glibc module-host root filesystem as one archive (`/usr/share/xkms-p11-host/rootfs.tar`, with its sha256) and `p11-kit-pin-check`; creates the `xkms-p11` user the server runs as; depends on `p11-kit-server>=0.26` |
| `trusted-platform-p11-host-openrc` | the `xkms-p11-kit` service and `/etc/conf.d/xkms-p11-kit` |

**Settings** (`/etc/strongswan.d/trusted-platform.conf`):

- `make_before_break = yes`, so a rekey installs the new SA before the old one
  goes;
- `cookie_threshold` and `init_limit_half_open`, the half-open IKE_SA limits
  that bound a flood of IKE_SA_INITs;
- the plugin set of §9.1 and nothing else (`load` is templated from the
  builder Makefile's `STRONGSWAN_PLUGINS`, the same list the package step
  checks);
- the VICI socket at the fixed path `/run/charon.vici`, which `swanctl` reads
  as well.

**`charon` service.** `need`s `net` and `xkms-p11-kit`, so charon never starts
without its key store. charon drops to `strongswan` and runs under
`socket-takeover` (below), which gives the vici plugin's socket to the account
platformd runs as (`CHARON_VICI_USER`/`CHARON_VICI_GROUP`, default `root:root`:
the installer runs platformd as root) at mode 0600 once charon has handed it to
`strongswan`. The VICI dialer refuses a socket its own uid does not own, so
the two accounts change together. A respawned charon recreates the
socket and the takeover runs again with it, so the window is that of one start,
not one health-check interval. The service refuses to start when that user or
group does not exist, and its start waits for the first takeover (owner and
mode 0600 both, since charon creates the socket as root first). The installer
adds `xkms-p11-kit` and `charon` to the default runlevel whenever their
`-openrc` packages are installed, and both generated platformd scripts start
`after charon`, so platformd finds the socket served at boot.

**`xkms-p11-kit` service.** Unpacks the root filesystem under
`/var/lib/xkms-p11-host` (again whenever the apk brings a different archive),
bind-mounts `/proc`, `/dev`, `/run/p11-kit` and the node's `/var/lib/xkms`
into it and runs `p11-kit server` in a chroot, which hosts
`libxkms_pkcs11.so` on `/run/p11-kit/xkms.sock`. The server runs under
`socket-takeover` too, which sets the socket to mode 0660, owner `xkms-p11`,
group `strongswan` (`XKMS_P11_SOCKET_GROUP`), after every (re)start.

The server runs as `xkms-p11`, the apk's own system user, which owns
`/var/lib/xkms` (0700) and `/run/p11-kit` and nothing else. The service keeps
root for the mounts, the chroot and the handover, and the server drops to the
user inside the chroot with `setpriv` (no new privileges, no supplementary
groups). `command_user` cannot do this: it drops before `chroot` runs.

The server exports one token, `pkcs11:token=trusted-platform-ipsec`, not every
token the module has. A token's label is blank until it is initialized, so an
uninitialized token is invisible through the socket, and nothing in charon's
group can initialize it and become its SO. An operator labels it, as root,
with the service stopped:

```sh
install -m 0600 /dev/stdin /run/xkms-p11-kit.so-pin   # the SO PIN, root's
rc-service xkms-p11-kit init_token
```

`init_token` refuses a PIN file that is not root's with mode 0600. It loads the
module directly in the chroot as `xkms-p11`, labels the token, and removes the
file once that succeeds. The user PIN and the IKE key are then set through the
socket.

**`socket-takeover`.** Both services run their daemon through this wrapper,
which supervise-daemon starts again on each respawn. It removes a stale socket,
starts a detached watcher and `exec`s the daemon, so supervise-daemon signals
and reaps the daemon itself. The watcher waits until the socket exists and is
owned by the daemon's own user, then sets the mode and hands it over, mode
first. The wait is bounded (`CHARON_TAKEOVER_TRIES`, 10 s;
`XKMS_P11_TAKEOVER_TRIES`, 30 s, for the slow first module load): a daemon that
never serves the socket, or whose socket cannot be handed over, is stopped so
supervise-daemon restarts it.

**The version pin.** A 0.26 client against an older server corrupts CKA_ID
(§9.2), so the 0.26 minimum is enforced four times, and none can be configured
away: the `p11-kit-server>=0.26` dependency of both apks, the module-host
Dockerfile (`dpkg --compare-versions ... ge 0.26`), the module-host `APKBUILD`
(`p11-kit-pin-check` on the version recorded in the archive) and the service
start (the same check on the unpacked root filesystem).

**Script modes.** abuild copies an aport's sources with the mode the checkout
gave them, and git records only the executable bit. The `APKBUILD` therefore
runs `p11-kit-pin-check` through `sh`, and every source it runs directly or
installs with `-Dm755` is tracked executable; `pkg/arch`
(`TestIPsecPackaging_ExecutedSourcesAreExecutable`) fails when one is not.

**The module host archive** comes from `make ipsec-module-host`
(`build/docker/strongswan-builder/modulehost/Dockerfile`, the module built
against glibc). `make strongswan-build` takes it, and `XKMS_VERSION` (the
go-xkms release, which becomes the apk's version), as inputs.

**Media.** `pkg/iso` `PlatformPackages()` names the four built apks and
`p11-kit-server` from the Alpine mirror. `--platform-apk-dir` on
`platformctl iso create` and `platformctl diskimage create` points at the
builder's output; the install media, the factory image and the netboot sets all
get them through the one `StageInstallMedia` hook, into the offline
`apks-prefetch` repository. Without the flag the media carry none of them.
`pkg/iso` fails the build when the directory lacks an apk, the index does not
list it, or an apk is not the one its index entry describes: its size against
`S:`, every gzip stream against its CRC, and its control segment against `C:`
(`verifyPlatformAPK`). Unlike a mirror apk, a platform-built apk is never
taken from a work directory reused across builds: a rebuild keeps its version
and pkgrel, so the file of that name there may be an earlier build's.
`downloadPackage` copies it over that file every time and checks the copy
against the index entry as well. `GenerateAPKINDEX` skips a malformed mirror apk but
fails on a platform-built one, which the install asks for by name. The flag is
refused without pre-fetch and for media that fetches its install config from a
config server (`ValidatePlatformAPKDir`), the two cases in which a node could
not install the packages. The builder containers run without host bind
mounts (`pkg/diskimage/runner`, `build/docker/run-builder.sh`), so the
directory is copied in, not mounted. `TestPlatformPackages_MatchTheBuilder` and
`pkg/arch/ipsec_packaging_test.go` fail when the apk names, socket paths,
plugin placeholders or the pin differ between the builder, the services, the
media and the suite.

---

## 802.1X port authentication in the policy engine

Certificate-based port access control in the SDN policy engine.

### Overview

The SDN policy engine implements IEEE 802.1X-style port-based network access control
using certificate-based authentication. Instead of traditional EAP/RADIUS, devices
authenticate using IDevID certificates issued through ACME enrollment.

### Architecture

```
┌───────────────────┐     ┌───────────────────┐     ┌───────────────────┐
│      Device       │     │    SDN Policy     │     │    Certificate    │
│                   │     │      Engine       │     │     Authority     │
│  ┌─────────────┐  │     │                   │     │                   │
│  │  TPM 2.0    │  │     │  ┌─────────────┐  │     │  ┌─────────────┐  │
│  │ IDevID Key  │  │     │  │ Port State  │  │     │  │ ACME Server │  │
│  └─────────────┘  │     │  │ Machine     │  │     │  └─────────────┘  │
│                   │     │  └─────────────┘  │     │                   │
│  ┌─────────────┐  │     │                   │     │  ┌─────────────┐  │
│  │ ACME Client │──┼────────>│ Enrollment  │──┼──────>│ Issue Cert  │  │
│  └─────────────┘  │     │   │ Hook        │  │     │  └─────────────┘  │
│                   │     │   └─────────────┘  │     │                   │
└───────────────────┘     │                   │     └───────────────────┘
                          │  ┌─────────────┐  │
                          │  │    Flow     │  │
                          │  │ Controller  │  │
                          │  └─────────────┘  │
                          └───────────────────┘
```

### Port State Machine

The policy engine manages port authentication through a state machine
(`pkg/sdn/policy/state.go`). The enrollment path is:

```
Unconnected ──SetPortState(provisioning)──▶ Provisioning      provisioning zone (VLAN x05)
                                                 │
                         OnEnrollmentComplete(event)
                                                 ▼
                                             Enrolled           still the provisioning zone,
                                                 │              awaiting client activation
                                ActivateDevice(plan)
                                                 ▼
                                            Authorized          the zones of the device
                                                                role's port class
```

`RegisterPort(mac, portID)` on the enrollment hook only records the
MAC-to-port mapping; the port enters provisioning through `SetPortState`.
`OnCertificateExpired` and `OnCertificateRevoked` **block** the port. Leaving
blocked takes an administrator: `UnblockPort` removes the drop flows, brings
the port up and returns it to provisioning.

`ActivateDevice` moves a port to quarantined instead of authorized when the
zone in the certificate differs from the zone of the device profile. Failed
attestation is handled separately by `QuarantineManager`: a warning-level
violation puts the port in the quarantine zone and a severe one blocks it.

Every VLAN comes from the environment's network plan
([reference network](../architecture/reference-network.md)): quarantine is
VLAN x04 of the environment block (404 in environment 4), provisioning x05.

### Certificate-Based Policies

#### Policy Extraction

The policy engine extracts network policies from X.509 certificates:

```go
// PolicyExtractor interface
type PolicyExtractor interface {
    ExtractPolicy(cert *x509.Certificate) (*PortPolicy, error)
    ExtractTenantID(cert *x509.Certificate) (string, error)
    ExtractZone(cert *x509.Certificate) (string, error)
    ExtractACLs(cert *x509.Certificate) ([]ACLRule, error)
}

// X509PolicyExtractor, the default:
// - TenantID: Subject.OrganizationalUnit[0]; O and CN are never used
// - Zone: the network-zone extension (1.3.6.1.4.1.29377.101.21), optional
// - ACLs: one allow-all rule (priority 100); no certificate extension is read
```

A certificate without an organizational unit has no tenant and is refused with
`ErrMissingTenantID`. For a zone the resolved zone set does not declare,
`ExtractPolicy` returns a policy that names the quarantine zone together with
`ErrZoneNotDeclared`; `AuthenticatePort` treats that error as a failed
authentication and moves the port to unauthorized.

#### Certificate Fields Used

| Field | Policy Attribute | Example |
|-------|------------------|---------|
| Subject.OrganizationalUnit (first value) | Tenant ID | "tenant-a" |
| NotAfter | Policy expiration (`ExpiresAt`) | 2026-01-01 |
| Network-zone extension | Zone | "hypervisor" |

#### Policy Structure

```go
type PortPolicy struct {
    // TenantID from the certificate subject
    TenantID string

    // Zone, when set, is resolved to the VLAN through the zone plan
    Zone zone.Zone

    // VLAN, resolved from Zone or supplied directly when Zone is empty
    VLAN uint16

    // ACL rules
    ACLs []ACLRule

    // The authenticating certificate
    Certificate *x509.Certificate

    // Expiration time
    ExpiresAt time.Time

    // When the policy was issued
    IssuedAt time.Time

    // Metadata for logging/auditing
    Metadata map[string]string
}

type ACLRule struct {
    Priority    int
    Match       FlowMatch
    Action      FlowAction
    Description string
}
```

### Enrollment Integration

#### SDN Enrollment Hook

The enrollment hook moves a fabric port to enrolled once its certificate is
issued:

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"

// Create enrollment hook
config := policy.SDNEnrollmentHookConfig{
    Logger:       logger,
    PolicyEngine: policyEngine,
    ProfileDAO:   profileDAO,
}

hook, err := policy.NewSDNEnrollmentHook(config)
```

`SDNEnrollmentHookConfig` also takes `MACExtractor`, `PortBinder`,
`Extractor` and `Zones`. `NewSDNEnrollmentHookAdapter`
(`pkg/webservice/v1/registry.go`) registers the hook with the ACME server as an
order-finalize hook, which calls `hook.OnEnrollmentComplete(event)` for every
device (TCG CSR) enrollment.

#### Enrollment Event

```go
type EnrollmentEvent struct {
    // Request context
    Context context.Context

    // Issued certificate
    Certificate *x509.Certificate

    // The same certificate, PEM-encoded
    CertificatePEM []byte

    // Client IP (for ARP lookup)
    ClientIP string

    // TCG-CSR-IDEVID specific fields
    IsTCGCSR      bool
    ProductModel  string
    ProductSerial string

    // Device permanent identifier
    PermanentIdentifier string

    // Profile MAC already verified against the enrolling endorsement key;
    // used instead of the ARP entry of ClientIP. Empty when none
    VerifiedMAC string

    // Profile whose bound endorsement key matched the enrolling TPM; its
    // policy is applied and no match rule overrides it. 0 when none
    VerifiedProfileID uint64
}
```

#### Enrollment Flow

1. **Device connects** - Port registered in Provisioning state (provisioning zone, VLAN x05)
2. **ACME enrollment** - Device obtains IDevID certificate
3. **Hook triggered** - OnEnrollmentComplete called with certificate
4. **Profile lookup** - Use the verified profile when the event names one; otherwise find the device profile by product serial, then by MAC (the verified MAC, else the ARP entry of the client IP)
5. **State transition** - Port moves to Enrolled state
6. **Client activation** - Device calls /api/v1/device/activate
7. **Policy applied** - The policy of the activation plan is installed on the port

Steps 1 and 5 require a fabric port. When enrollment happens before the
device attaches to the OVS fabric (e.g. over the management LAN), the hook
logs a WARN, records the pending activation with the device MAC, and returns
success; the state transition is deferred until the port exists, and
activation resolves the port from the MAC once a connect event has
registered it.

### State Transitions

#### Valid Transitions

| From | To |
|------|----|
| Unconnected | Provisioning |
| Provisioning | Enrolled, Unauthorized, Authenticating, Authorized |
| Enrolled | Authorized, Provisioning |
| Unauthorized | Authenticating, Provisioning |
| Authenticating | Authorized, Unauthorized |
| Authorized | Unauthorized, Quarantined |
| Quarantined | Authorized, Provisioning |
| Blocked | Unconnected (admin reset), Provisioning (admin re-enrollment) |
| Any other state | Blocked |

`OnEnrollmentComplete` moves provisioning to enrolled, `ApplyPolicy` moves
the port through authenticating to authorized (enrolled may go straight to
authorized), `ActivateDevice` moves the port to quarantined on a zone mismatch,
and `BlockPort`, `OnCertificateExpired` and `OnCertificateRevoked` move any
state to blocked.

#### Transition Handlers

```go
// Set port state directly
err := engine.SetPortState("eth1", policy.PortStateProvisioning)

// Apply policy (transitions through authenticating to authorized)
err := engine.ApplyPolicy("eth1", portPolicy)

// Block port (installs DROP flows)
err := engine.BlockPort("eth1")

// Unblock port (removes DROP flows, returns to provisioning)
err := engine.UnblockPort("eth1")
```

### Policy Engine API

#### Port Management

```go
// Get current port state
state, err := engine.GetPortState("eth1")

// Get detailed port info
info, err := engine.GetPortInfo("eth1")
// Returns: PortID, State, Policy, LastStateChange, AuthAttempts,
// LastAuthAttempt, ErrorCount, LastError

// Get current policy
policy, err := engine.GetPolicy("eth1")
```

#### VLAN Management

```go
// Set port VLAN directly (OVSDB tag)
err := engine.SetPortVLAN("eth1", 100)

// Get port VLAN (from policy)
vlan, err := engine.GetPortVLAN("eth1")
```

#### Certificate Authentication

```go
// Authenticate port with certificate
err := engine.AuthenticatePort("eth1", certificate)

// Handle certificate expiry (blocks the port)
err := engine.OnCertificateExpired("eth1")

// Handle certificate revocation (blocks the port)
err := engine.OnCertificateRevoked("eth1")
```

### Flow Rules Generated

Rule priorities are offsets from a base priority of 1000
(`pkg/sdn/policy/rules.go`).

#### Provisioning, Enrolled, Authenticating, Quarantined

`SetPortState` installs no flows for these states. What a provisioning port
reaches is set by the zone the port sits in, not by this engine.

#### Authorized State

`ApplyPolicy` takes one of two paths:

- **Zone path** — the policy carries a zone and a `ZoneFlowManager` is
  configured. `ApplyZoneFlows` resolves the zone's VLAN, sets it as the
  port's access VLAN through OVSDB (clearing any trunk), replaces the port's
  flows with the per-zone template flows and appends the inter-zone matrix
  rules. A quarantine-zone policy is refused when no `ZoneFlowManager` is
  configured.
- **VLAN path** — no zone, `VLAN` set. The VLAN is set through OVSDB, then:

```
# VLAN tag
priority=1100,in_port=<port>,actions=mod_vlan_vid:<vlan>,<terminal>

# Each ACL, at 1000 + the ACL's priority: an allow ends in <terminal>, a deny
# in drop. A layer 4 match that names no address family gives an IPv4 and an
# IPv6 rule
priority=1100,in_port=<port>,dl_vlan=<vlan>,...,actions=<terminal>

# Only when the policy has no ACLs: default allow
priority=1000,in_port=<port>,dl_vlan=<vlan>,actions=<terminal>
```

`<terminal>` is the engine's configured terminal action (`Config.Terminal`).
No default-drop rule is installed.

#### Unauthorized State

```
priority=1500,in_port=<port>,actions=drop
```

#### Blocked State

```
# High priority drop for all traffic
priority=2000,in_port=<port>,actions=drop

# Additionally, OVSDB sets the port admin state down
```

### Certificate Monitoring

#### Enable Monitoring

```go
config := policy.Config{
    BridgeName:       "br0",
    Decider:          portDecider,    // required: makes the port admission decision
    FlowController:   flowController, // must also implement OVSPortController, or set PortController
    EnableMonitoring: true,
    MonitorConfig: policy.MonitorConfig{
        CheckInterval:   time.Hour,
        ExpiryThreshold: 7 * 24 * time.Hour, // 7 days
    },
}

engine, err := policy.NewEngine(config)

// Get monitor for callbacks
monitor := engine.GetMonitor()
if err := monitor.Start(ctx); err != nil {
    return err
}
defer monitor.Stop()
```

#### Expiry Handling

The monitor runs only when `EnableMonitoring` is set and `Start` is called.
`CheckInterval` defaults to 5 minutes and `ExpiryThreshold` to 24 hours. Every
`CheckInterval` the monitor checks each port's certificate:
1. Expiring within `ExpiryThreshold` - the registered callbacks are notified; the port is unchanged
2. Expired - the callbacks are notified and `OnCertificateExpired` removes the port's flows and blocks it
3. Revoked, according to the configured `CertificateValidator` - the `OnRevoked` callbacks are notified and the port is blocked

### Integration with Compute

The compute orchestrator integrates with SDN policy for VM network access:

```go
// Configure orchestrator with policy engine
config := &compute.OrchestratorConfig{
    PortAuthEnabled: true,
    PolicyEngine:    policyEngine,
}

orchestrator, err := compute.NewQEMUOrchestrator(config, logger)

// When VM network is attached, port enters provisioning
err = orchestrator.AttachNetwork(ctx, instanceID, "eth0")

// After enrollment, activate the instance
err = orchestrator.ActivateInstance(ctx, instanceID, productionPolicy)
```

See [802.1X Network Attachment](../compute/engineering.md#8021x-network-attachment) for details.

### Security Considerations

1. **Certificate Validation** - `AuthenticatePort` validates the certificate with the `CertificateValidator`, when one is configured, before extracting a policy
2. **Revocation Checking** - `DefaultCertificateValidator` checks an in-memory revocation list (`AddRevoked` / `RemoveRevoked`); there is no CRL or OCSP check
3. **Expiry Enforcement** - The monitor, when started, blocks the port of an expired certificate
4. **Zone Isolation** - Provisioning and quarantine are separate zones; an undeclared certificate zone never authorizes the port
5. **Defense in Depth** - Both an OpenFlow drop and the OVSDB admin state for blocking
6. **Audit Logging** - Policy application, removal, block and unblock are logged with the port id
7. **Attempt Counting** - `AuthAttempts` is counted per port; no limit is enforced

### Troubleshooting

#### Port Stuck in Provisioning

```bash
# Check port state
platformctl sdn port state eth1 --bridge br0

# Verify enrollment completed
journalctl -u platformd | grep -e "processing enrollment completion" -e "awaiting activation"

# Check ARP table for MAC
cat /proc/net/arp | grep <ip>
```

#### Certificate Not Accepted

```bash
# Verify certificate validity
openssl x509 -in cert.pem -noout -dates

# Check certificate chain
openssl verify -CAfile ca.pem cert.pem

# View certificate details
openssl x509 -in cert.pem -noout -text
```

#### Flows Not Applied

```bash
# Check OpenFlow flows
ovs-ofctl dump-flows br0 | grep <port>

# Verify port VLAN
ovs-vsctl get port eth1 tag

# Check bridge configuration
ovs-vsctl show
```

---

## Test layers and targets

How the SDN packages are tested.

### Overview

Unit tests run in memory with mocks; integration tests run in the devcontainer
against a real OVS.

### Test Layers

| Layer | Location | Dependencies | Run by |
|-------|----------|--------------|--------|
| Unit | `pkg/sdn/*/` | None (mocks) | `make test`; CI's `race` job runs `make test-race` |
| Integration | `test/integration/sdn/` | OVS, swtpm and platformd in the devcontainer | `make integration-test-sdn`; CI's `integration` job |
| Stress | `test/integration/sdn/stress/` | Privileged devcontainer | `make stress-sdn`; CI's `integration` job |
| Benchmark | `pkg/sdn/*/benchmark_test.go` | None | `make bench-sdn` |

`make test` runs every `pkg/sdn/...` package except `pkg/sdn/netlink`, which
`TEST_EXCLUDE` in the Makefile leaves out because it needs root and netlink.
Its tests carry no build tag. No CI stage and no integration target runs them;
`make test-pkg PKG=./pkg/sdn/netlink/` and `make coverage-sdn` do.

### Unit Tests

#### Requirements

- Run in memory, no system modifications
- Test both success and error paths

#### Package Layout

Each package keeps its tests beside the code, one `_test.go` file per source
file plus coverage files. The core packages:

| Package | Test files cover |
|---------|------------------|
| `pkg/sdn/arp` | `/proc/net/arp` parsing and lookup (`arp_test.go`), duplicate address detection (`dad_test.go`, `dad_frame_test.go`) |
| `pkg/sdn/openflow` | Client against a mock switch (`client_test.go`, `client_batch_test.go`), message encoding (`messages_test.go`, `protocol_test.go`), groups, meters, conntrack, Nicira extensions, tunnels |
| `pkg/sdn/ovs` | OVSDB client against a mock server (`client_test.go`), bridges, ports, flows and flow grammar, QoS, VXLAN, `ovs-appctl` (`appctl_test.go`), types |
| `pkg/sdn/netlink` | Links and TAP devices, with mock netlink handles (`mock_netlink_test.go`, `tap_mock_test.go`) |
| `pkg/sdn/policy` | Engine, state machine (`state_test.go`), port state transitions across network phases against a recording flow controller (`state_transition_test.go`), certificate extraction, monitor, enrollment hook, quarantine, admission, zone flows |

The netlink package calls the kernel through the `NetlinkOps` interface
(`netlink_ops.go`). A test installs a mock with `SetNetlinkOps` and restores the
real one with `ResetNetlinkOps`. The tests that need real links
return early, or check only the error path, when they do not run as root.

#### Mock Servers

##### Mock OpenFlow Server

`pkg/sdn/openflow/mock_server_test.go` defines `mockOFServer`, a TCP listener
that answers the OpenFlow handshake and records the messages the client sends.

##### Mock OVSDB Server

`pkg/sdn/ovs/mock_server_test.go` defines `mockOVSDBServer`, a JSON-RPC
listener over in-memory `mockDatabase` / `mockTable` contents.

#### ARP Test Data

The ARP tests write literal `/proc/net/arp` text to a temp file
(`sampleARPTable` in `pkg/sdn/arp/arp_test.go`):

```
IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
```

The policy tests generate their certificates. The gateway packages keep fixtures
in `testdata/` directories beside the tests that read them.

### Integration Tests

#### Location

`test/integration/sdn/` holds one package, `sdn`, plus the `stress/`,
`topology/` and `mock_bgp/` sub-packages. Among its files:

| File | Covers |
|------|--------|
| `openflow_native_test.go` | The pure Go OpenFlow client against a real bridge (`TestNativeOpenFlow_*`) |
| `arp_native_test.go` | The pure Go ARP reader against the kernel table (`TestNativeARP_*`) |
| `ovsdb_test.go`, `bridge_test.go`, `port_test.go`, `bridge_port_management_test.go`, `tap_test.go` | OVSDB, bridges, ports, TAP/veth/patch ports |
| `flow_test.go`, `flow_batch_test.go`, `openflow_rules_test.go` | Flow install, removal, priorities, per-phase rules |
| `policy_engine_integration_test.go`, `network_provisioning_test.go` | Policy engine, provisioning |
| `multiprotocol_test.go`, `overlay_multiprotocol_test.go`, `ipam_test.go`, `zone_test.go`, `nat64_surface_test.go`, `perf_cli_test.go` | The SDN, overlay, IPAM, zone, NAT64 and perf surfaces over CLI, REST, gRPC, QUIC, MCP and Unix |
| `gateway_*_test.go`, `ct_firewall_test.go`, `nat_dual_uplink_test.go`, `group_lb_test.go`, `nat64_*_test.go` | The gateway datapath |
| `*_netns_test.go`, `overlay_nd_test.go` | Network-namespace tests: FHRP, host firewall, tunnels, ND suppression |

`run-tests.sh` and `README.md` beside them describe the standalone setup.

#### Build Tags

```go
//go:build integration

package sdn
```

#### Test Requirements

- Run in the privileged devcontainer, never on the host
- OVS installed and running
- Root permissions for OVS operations
- Veth pairs created through `pkg/testenv` (`NewVeth`, `VethArgs`,
  `VethNetnsArgs`), which give both ends one tx and one rx queue; see
  [Test Veths Have One Queue Per End](../test/integration.md#test-veths-have-one-queue-per-end)

### Makefile Targets

| Target | Runs |
|--------|------|
| `make test` | All unit tests, `pkg/sdn/netlink` excluded |
| `make test-pkg PKG=./pkg/sdn/openflow/` | One package with the derived build tags; add `TESTFLAGS='-run TestFoo -v'` to narrow it |
| `make coverage-sdn` | `./pkg/sdn/...` with a coverage profile and HTML report in the coverage directory |
| `make bench-sdn` | Benchmarks for vxlan, bgp, gateway, ipam, overlay, dhcp and openflow |
| `make bench-sdn-<pkg>` | One of those seven; `make bench-sdn-ipam`, `make bench-sdn-overlay`, `make bench-sdn-dhcp` and `make bench-sdn-bgp` are the IPAM, overlay, DHCP and BGP load profiles |
| `make integration-test-sdn` | `./test/integration/sdn/...` through the shared devcontainer runner (OVS, swtpm, platformd) |
| `make integration-test-sdn-full` | The SDN suite with OVS in a privileged devcontainer |
| `make integration-test-sdn-shell` | An interactive shell in the SDN devcontainer |
| `make integration-test-sdn-stress` | The stress package through the shared devcontainer runner |
| `make stress-sdn` | The stress package in a privileged devcontainer |
| `make stress-sdn-cluster` | Its `TestCluster*` tests only |

There are no per-package `test-sdn-*` targets; use `make test-pkg`. Never
hand-write the `-tags` list: derive it with `make -s print-build-tags`.

### Running Tests

#### Unit Tests (Fast, Local)

```bash
# One package
make test-pkg PKG=./pkg/sdn/openflow/

# One test
make test-pkg PKG=./pkg/sdn/openflow/ TESTFLAGS='-run TestClient_AddFlow -v'

# Race detector
make test-pkg PKG=./pkg/sdn/policy/ TESTFLAGS='-race'

# Coverage for all SDN packages
make coverage-sdn
```

#### Integration Tests (Container)

```bash
make integration-test-sdn
```

The runner is described in
[docs/test/integration.md](../test/integration.md).

#### End-to-End Test

```bash
# Full client-server test with OVS (requires root)
sudo platformctl iso test client-server --use-ovs
```

### Test Conventions

1. **Error Paths** - Test success and error
2. **Typed Errors** - Assert the error type, not its text
3. **Table Tests** - Use table-driven tests for multiple inputs
4. **Cleanup** - Always clean up resources in defer or t.Cleanup
5. **Parallel** - Mark independent tests with t.Parallel()
6. **Naming** - TestFunctionName_Scenario for clarity

### CI

The jobs are in `.github/workflows/ci.yml`.

- **`race`** runs `make test-race` in four shards (`SHARD=n SHARDS=4`), and its
  first shard also runs `make test-noopa`. No job runs `make test`. The job is
  skipped on a draft and on a docs-only PR (every changed file is markdown or
  under `docs/`).
- **`integration`** runs the suite `make integration-test` runs, split into
  seven parallel legs (`make integration-test-leg`; `INTEGRATION_LEGS` in
  `build/docker/devcontainer/run-integration-tests.sh`). `sdn` is in leg 5 and
  `sdn-stress` in leg 7. The job runs on a push to main, in the merge queue, on
  `workflow_dispatch`, on the weekly schedule, and on a PR labelled `ci:full`
  whose diff touches the integration paths, which include `pkg/sdn`.

A failed leaf test fails the `integration` job unless
`.github/foreign-failures.tsv` lists it (see
[docs/test/integration.md](../test/integration.md)). A PR without the label does
not run the job, so run `make integration-test-sdn` before merging an SDN change.

### Performance Testing

#### Benchmarks

Benchmark suites live alongside each package (e.g.
`pkg/sdn/openflow/benchmark_test.go` for OpenFlow message
marshal/unmarshal, `pkg/sdn/dhcp/benchmark_test.go` for DHCP). Run them
with `make bench-sdn`, or one package with `make bench-sdn-openflow`.

For live datapath measurements on a running gateway use
`platformctl sdn gateway perf` (see
[gateway/user.md — Measuring the datapath](../gateway/user.md#measuring-the-datapath)).

---

## Validating hardware offload

How to measure hardware offload and the datapath on your own hardware.

Concise procedure for validating OVS hardware flow offload and recording
datapath performance numbers. Companion to
[hw-offload.md](performance/hw-offload.md) (bring-up detail) and the
`platformctl sdn gateway perf` command
([user.md](../gateway/user.md#measuring-the-datapath)).

### Prerequisites

- Two nodes with offload-capable NICs cabled back-to-back or through a
  switch fabric rated for the target line rate. The NICs that offload are
  in the [support matrix](performance/hw-offload.md#nic-support-matrix).
- Kernel config verified on BOTH nodes — run the checks from
  [hw-offload.md §Kernel config](performance/hw-offload.md#kernel-config) on both.
  `CheckHWOffloadSupport` in `pkg/installer/hwoffload.go` implements the
  same symbol scan, but no installer step calls it, so the install log
  carries no report.
- A traffic generator peer: T-Rex (stateful profiles preferred for CT
  validation) or kernel `pktgen` for raw packet-rate ceilings.
- platformd running on the device-under-test (DUT) with the `sdn:`
  config section enabled so `platformctl sdn gateway perf` is served.

### Switchdev + hw-offload bring-up (DUT)

Follow [hw-offload.md](performance/hw-offload.md) §Bring-up order; summary:

```sh
# 1. NIC into switchdev mode BEFORE attaching to OVS
devlink dev eswitch set pci/<pcie-addr> mode switchdev

# 2. Enable OVS offload (declaratively via sdn.ovs.hw-offload, or):
ovs-vsctl set Open_vSwitch . other_config:hw-offload=true \
                            other_config:tc-policy=none
# then restart ovs-vswitchd with your distribution's service manager:
# hw-offload is read at vswitchd start

# 3. Attach the uplink + representors to the bridge, then verify
platformctl sdn gateway perf datapath   # hw_offload_enabled must be true
```

### Traffic methodology

- Path under test: the VXLAN overlay path (VNI → VLAN decap pipeline),
  MTU 9000 end-to-end (`ip link set <uplink> mtu 9000` on both ends and
  the generator).
- T-Rex: stateful HTTP-like profile with enough distinct flows to
  exceed the megaflow cache warm-up (≥ 64k concurrent), ramping to the
  target rate. Long-lived flows are REQUIRED — offload applies to
  established datapath flows.
- pktgen: fixed-tuple UDP streams for raw ceiling only; note pktgen
  traffic never establishes conntrack state, so use it for the
  stateless baseline row only.
- Each run: 5 minutes steady state after 1 minute warm-up; record the
  steady-state window only.

### Measurement procedure

For every run, capture BEFORE and AFTER snapshots on the DUT:

```sh
# 1. Datapath counters (hits/misses/lost + offloaded flow count)
platformctl sdn gateway perf datapath -o json

# 2. Offloaded flow inventory (per-flow, from ovs-vswitchd)
ovs-appctl dpctl/dump-flows type=offloaded | wc -l
ovs-appctl dpctl/dump-flows type=ovs | wc -l      # residual software flows

# 3. Representor/uplink hardware counters
ethtool -S <uplink> | grep -E 'rx_packets|tx_packets|rx_bytes|tx_bytes|discard|drop'

# 4. Conntrack population (CT offload verification)
platformctl sdn gateway perf conntrack -o json

# 5. Control-plane programming rate (unrelated to line rate; run once)
platformctl sdn gateway perf flows --count 10000 --batch -o json
```

**Acceptance criterion:** with steady-state established traffic, ≥ 99%
of packets must land on hardware-offloaded flows. Compute it from the
packet counts `ovs-appctl dpctl/dump-flows -m type=offloaded` and `type=ovs`
print per flow. `hits` in `perf datapath` is the total and is not split by
offload; `offloaded_flow_count` counts flows, not packets. Cross-check with the
`ethtool -S` representor counters: representor RX/TX barely moving while the
uplink counters race is the signature of working offload.

### Results template

Record measured values only, never projections or vendor datasheet numbers.

| Run | NIC / fw | Kernel | Profile (gen, flows, MTU) | Offered rate | Achieved rate | % pkts offloaded | dp hits Δ | dp misses Δ | dp lost Δ | CT entries | Notes |
|-----|----------|--------|---------------------------|--------------|---------------|------------------|-----------|-------------|-----------|------------|-------|
| baseline (offload off) | | | | | | 0% (by config) | | | | | |
| offload on, stateless | | | | | | | | | | | |
| offload on, stateful CT | | | | | | | | | | | |
| offload on, VXLAN overlay | | | | | | | | | | | |

### Troubleshooting

Flows not offloading (`dpctl/dump-flows type=offloaded` empty):

- `tc-policy` — must be `none` (or `skip_sw`); `skip_hw` disables
  offload by definition. Check `ovs-vsctl get Open_vSwitch . other_config`.
- Kernel symbols — re-run the [hw-offload.md](performance/hw-offload.md) config
  check (`CONFIG_NET_TC_SKB_EXT` missing is the classic silent failure:
  first-table flows offload, recirculated ones do not).
- NIC not in switchdev mode — `devlink dev eswitch show pci/<addr>`
  must report `mode switchdev`; legacy mode offloads nothing.
- vswitchd started before `hw-offload=true` was set — restart
  openvswitch; the flag is read once at start.
- CT flows staying in software — mlx5 CT offload needs
  `CONFIG_MLX5_TC_CT` plus ConnectX-6+ firmware; check
  `dmesg | grep -i 'ct offload'` and the mlx5 firmware release notes.
- Individual flow rejection reasons — `ovs-appctl coverage/show` and
  `ovs-vsctl get Open_vSwitch . other_config:tc-policy`, then
  `tc -s filter show dev <representor> ingress` to see whether the
  filter carries `in_hw`/`not_in_hw`.

### Related

- [hw-offload.md](performance/hw-offload.md) — requirements, bring-up, verification detail
- [user.md §Measuring the datapath](../gateway/user.md#measuring-the-datapath) — the perf CLI
- [Performance](firewall/architecture.md#performance) — ct pipeline characteristics

---

## 10. Related

- [architecture.md](architecture.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/gateway/`](../gateway/) — gatewayd, BGP, IPAM at the edge, reverse proxy
- [`docs/switch/`](../switch/) — physical switch detail
- Deep dives: [802.1X port authentication in the policy engine](#8021x-port-authentication-in-the-policy-engine), [configuration.md](configuration.md),
  [provisioning.md](provisioning.md), [Test layers and targets](#test-layers-and-targets) and
  [overlay/](overlay/README.md). The
  `dhcp/`, `fabric/`, `firewall/`, `ipam/`, `performance/` and `tunnel/`
  subdirectories carry their own status. BGP has its own subfolder,
  [bgp/](bgp/architecture.md)
