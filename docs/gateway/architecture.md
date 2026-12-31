# Edge Gateway Architecture

> **Status: NORMATIVE** · Scope: `pkg/sdn/gateway/`, `pkg/proxy/`, `cmd/gatewayd` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

## The problem

Every network the platform touches has an edge: a WAN link, an IoT segment, an
upstream that speaks BGP, a client that arrives over HTTPS. Those terminations
have nothing to do with each other technically, but they share one property —
**they are where untrusted traffic meets the platform**. Scattering them across
the control plane would put untrusted termination in the same process as the
Raft cluster and the API surface.

## The shape chosen

A **separate binary** — `gatewayd` — running the **edge/gateway node role**.
Roles are configuration, not binaries: `platformd` runs as control-plane or
worker; `gatewayd` is the edge. A gateway terminates and routes; it does not
serve the composed platform SDK.

Its capabilities are **independently enabled service sections**
(`pkg/sdn/gateway/node.go`):

| Constant | Value | What it does |
|---|---|---|
| `ServiceOverlay` | `overlay` | VXLAN/EVPN overlay participation |
| `ServiceEdge` | `edge` | IoT device onboarding |
| `ServiceTransit` | `transit` | BGP transit for IP blocks |
| `ServiceBGP` | `bgp` | BGP speaker |
| `ServiceFirewall` | `firewall` | Packet filtering |
| `ServiceDHCP` | `dhcp` | DHCP service |
| `ServicePXE` | `pxe` | Network boot |
| `ServiceInspection` | `inspection` | Inspection of a tenant's outbound TLS ([../gateway-inspection/](../gateway-inspection/)) |
| `ServiceLoadBalancer` | `load-balancer` | VIP load balancing |
| `ServiceNAT` | `nat` | Network address translation |
| `ServiceNAT64` | `nat64` | NAT64 translation for IPv6-only clients |
| `ServiceTunnels` | `tunnels` | Tunnel management |
| `ServiceProxy` | `proxy` | The trusted authenticating reverse proxy |
| `ServiceHostFW` | `hostfw` | The nftables host packet filter |
| `ServiceRIB` | `rib` | The owner of the kernel routes that `tunnels` and `transit` produce; enabled with either |
| `ServiceFHRP` | `fhrp` | First-hop redundancy (VRRPv3) |
| `ServiceManagementVPN` | `management-vpn` | The attested remote-access VPN ([../vpn/](../vpn/)) |
| `ServiceVPNWireGuard` | `vpn-wireguard` | The kernel side of the management VPN's WireGuard plane |

**The values `load-balancer`, `management-vpn` and `vpn-wireguard` are
hyphenated.** Configuration that writes `loadbalancer` does not match.
The configuration key of `management-vpn` is `management_vpn`, with an
underscore.

### `GatewayMode` is deprecated compatibility, not the model

`pkg/sdn/gateway/compat.go` declares `GatewayMode`, a bitmask with three values:
`GatewayModeOverlay`, `GatewayModeEdge` and `GatewayModeTransit`. The type is
marked deprecated. It is kept for API compatibility.

It maps only three of the services (`serviceToMode` / `modeToService`).
**Do not model a gateway as a mode.** The bitmask cannot express the other
services, and anything built on it will be wrong for a gateway that runs
firewall, DHCP, PXE, LB, NAT, tunnels or proxy. `SetGatewayMode` still exists
as an RPC and `platformctl sdn gateway mode set` still exists as a verb — both
are the compatibility surface.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Run edge services inside `platformd`** | Puts untrusted WAN and IoT termination in the same process as the Raft cluster and the composed API. A gateway compromise would be a control-plane compromise. |
| **A `mode` bitmask as the configuration model** | Most services have no bit. Every added service would need a new bit and a new mapping in two directions. |
| **A separate binary per edge function** | One binary for each function to deploy, version and attest, all sharing the same datapath and the same node identity. One binary with config-driven sections keeps the attestation surface singular. |
| **A general-purpose reverse proxy in front of the platform** | An off-the-shelf proxy authenticates a user or a token. The trusted proxy authenticates against the platform's own identity chain and consults the SDN zone matrix, so a route's reachability follows network zoning rather than being configured twice. |
| **Letting the gateway serve the composed SDK** | Then the edge would need the whole stack's surface at the point where untrusted traffic lands. Gateways consume control-plane configuration; they do not re-export it. |

### IPv6-only clients — NAT64, DNS64 and 464XLAT

A client zone can be IPv6-only: RFC 6146 NAT64 with RFC 6147 DNS64, and RFC 6877
464XLAT for clients that need literal IPv4. The translator, its pipeline gate and
its health are in `pkg/sdn/gateway/services/nat64`. DNS64 is in `pkg/dns`
(`DNS64Config`).

- **The PLAT is the Jool kernel translator, packaged by Alpine.** The gateway
  owns the Jool instance the way it owns nftables and the OVS bridge: it
  renders the configuration, drives it, watches it, and refuses to start the
  section when the module is not loadable. The gateway node templates install
  `jool-modules-lts`, `jool-tools` and `jool-tools-openrc`, so the kernel module
  comes from the distribution and not from an out-of-tree build. The init script
  loads the module when `nat64:` is enabled.
- **DNS64 is the CoreDNS `dns64` plugin inside `pkg/dns`,** enabled for the
  selected resolver listeners with the prefix the translator uses (the
  well-known `64:ff9b::/96` or a site prefix).
- **A Go userspace translator is not implemented.** The measurement program in
  `test/spike/nat64` shows its ceiling (below).
- **An eBPF translator is not implemented.** It adds a clang/BTF toolchain and
  a verifier-bound program to the build surface for no current need.
- **464XLAT's CLAT is the client's job.** The client discovers the prefix
  by RFC 7050 (AAAA for `ipv4only.arpa`), which DNS64 answers. The gateway is the PLAT only.

| Option | Measured / known | Why it is or is not the default |
|---|---|---|
| **Jool kernel module (chosen)** | Packaged by Alpine; RFC 6146 and RFC 7915 in the kernel, including ICMP, fragments and session timeouts | Distribution-packaged and kernel-resident. The gateway drives it as it drives nftables: a rendered configuration, applied and verified. The cost is a module dependency the section checks at start. |
| Go userspace translator | Spike `test/spike/nat64` (`//go:build spike`): one goroutine per direction, a lock-guarded binding table, two TUNs, UDP/TCP only. 24-core Xeon Gold 6258R, user namespace, bidirectional with echo, three 5 s runs each: **1.0–1.14 Gbit/s goodput at 1200 B (106k–119k pps)**; **85–88 Mbit/s at 64 B (165k–171k pps)** | The pps ceiling, not the bandwidth, is the limit: ~170k pps without per-core fan-out means small-packet workloads saturate one core at a fraction of a 10 GbE uplink. Every packet crosses the kernel boundary twice. RFC 7915 ICMP, fragment and timeout handling is all code to write and maintain, and it is one more packet parser. |
| OVS-native | `ct(nat)` cannot rewrite between address families; OpenFlow has no header-family transform | Not implementable in the pipeline. The pipeline's role is the gate, a table-27 divert of `dl_type=0x86dd, ipv6_dst=<prefix>` to the translator port, above the `prioIPv6Pass` pass-through. |
| Tayga (userspace, packaged elsewhere) | Not in Alpine 3.22; single-threaded TUN, stateless (needs a NAT44 stage behind it) | Same ceiling as the Go translator with a second dependency and no session state. |
| eBPF XDP/TC translator | No measurement; verifier limits fragments and ICMP error translation; needs BTF and a clang toolchain in the build | A larger build surface for no current need. |

The trade-off the table settles is **dependency versus ceiling**: a kernel
module the distribution ships, or a translator the platform ships whose
small-packet rate is one core wide. The gateway already depends on the
distribution kernel for OVS, XFRM, WireGuard and nftables; one more module in
that set is a smaller surface than a second packet parser in the daemon. The
packet path and the section shape are in
[engineering.md](engineering.md) §5 "IPv6-only clients".

## Component boundaries

| Piece | Package | Notes |
|---|---|---|
| Gateway node model, service registry | `pkg/sdn/gateway/node.go`, `types.go`, `runtime.go`, `handlers.go` | The service constants, the builder table that turns an enabled section into a running backend, and the refusal of a section that has none |
| Supervisor seam | `pkg/sdn/gateway/supervised.go` | `ServiceSupervisor`, the handler that relays a section to a child process, and `ServiceReports` |
| Supervisor IPC | `pkg/sdn/gateway/ipc/` | gRPC over a Unix socket, callers admitted by process identity; the contract is `ipc/proto/ipc.proto` |
| Deprecated mode compatibility | `pkg/sdn/gateway/compat.go` | Do not build on it |
| Overlay mode | `pkg/sdn/gateway/modes/` — `overlay.go`, `overlay_evpn.go`, `overlay_flows.go`, `overlay_flowtable.go`, `overlay_nd.go`, `errors.go` | The only mode handler. `transit` runs the `pkg/sdn/bgp` speaker from `handlers.go`; `edge`, `dhcp` and `pxe` are built by `edge_service.go`, `dhcp_service.go` and `pxe_service.go` |
| Edge onboarding | `pkg/sdn/gateway/services/edge/` | Challenge, evidence and verdict exchange; admission fails closed |
| Management VPN builder | `pkg/sdn/gateway/vpn_service.go` | `buildManagementVPN`, the builder-table entry for `management-vpn` |
| Pipeline ownership | `pkg/sdn/gateway/pipeline.go` | The base pipeline's `CookiePipeline` and `ErrPipelineOwned` when another gateway holds the bridge |
| Firewall, NAT, load balancer, NAT64, perf | `pkg/sdn/gateway/services/{firewall,loadbalancer,nat64,perf}` | NAT is `firewall.NewNAT` |
| Host packet filter | `pkg/sdn/gateway/services/hostfw/` | |
| Route owner | `pkg/sdn/gateway/rib/` | The kernel routes and rules of the route producers, by protocol number and administrative distance |
| Management VPN admission | `pkg/sdn/gateway/services/vpn/` | |
| Anycast origination | `pkg/sdn/gateway/anycast/`, `anycast_service.go` | Originates the `anycast:` prefix through the transit speaker |
| Process model | `pkg/sdn/gateway/process/` | Process classes and the supervisor; see [supervisor.md](supervisor.md) |
| Secret store | `pkg/sdn/gateway/secrets/` | The `secret-store:` section |
| Control-plane liaison | `pkg/sdn/gateway/controlplane/` | State reporting and desired-config fetch |
| Gateway state | `pkg/sdn/gateway/state/` | |
| Zone service | `pkg/sdn/gateway/zone_service.go` | Network zones at the edge |
| Proxy service adapter | `pkg/sdn/gateway/proxysvc/` | |
| **The trusted reverse proxy** | `pkg/proxy/` | Its own package: `authchain.go`, `attestation.go`, `tokenauth.go`, `policy.go`, `balancer.go`, `router.go`, `listener.go`, `handler.go`, `identity.go`, `audit.go`, `metrics.go`, `transport.go`, `config.go`, `deps.go`, `errors.go`, `proxy.go`, `proto.go` |
| Binary | `cmd/gatewayd/main.go` | |
| **Import closure** | enforced by `pkg/arch/gatewayguard_test.go` | Separate from the layer guard; never weaken it |

The Go SDK reaches this feature through `services/gateway` and `services/proxy`.

`gatewayd` has its **own import-closure guard test**
(`pkg/arch/gatewayguard_test.go`), separate from the layer guard. That is
deliberate: the binary that terminates untrusted traffic should not silently
acquire the whole platform's dependency tree.

## The trusted reverse proxy

`pkg/proxy/` is what makes this a *trusted* gateway rather than a router with a
proxy bolted on. Three files carry the distinction:

- **`authchain.go`** — a chain of authentication mechanisms rather than one.
- **`attestation.go`** — attestation is one of the links, so a route can require
  the *client machine* to be attested, not merely the user authenticated.
- **`tokenauth.go`** — broker-token validation. The platform validates the `scp`
  claim offline; it is **not** a token-authorization decision point and does not
  run an authorization engine for tokens.

`authchain.go` and the `GetZoneMatrix` RPC connect proxy routing to SDN zones: a
route's reachability is derived from network zoning rather than configured
separately and left to drift.

## Data flow — a request arriving at the edge

1. TLS terminates on the proxy listener (`listener.go`).
2. Every client-supplied identity header is removed (`handler.go`). The router
   then matches the host and path to a route (`router.go`). A request that
   matches no route gets `404`.
3. For a route that is not public, the auth chain runs (`authchain.go`, `Chain`): authentication, zone
   reachability, attestation, token scopes and the route's OPA policy
   (`policy.go`), as the route requires them.
4. The balancer picks a backend from the route's pool (`balancer.go`).
5. The request is forwarded (`transport.go`). The decision is audited
   (`audit.go`) and counted (`metrics.go`).

The auth chain fails closed.

## The host packet filter

Open vSwitch filters what crosses the bridge. It structurally cannot filter
traffic addressed to the host itself — the daemons' listeners, ssh, the tunnel
endpoints. The gateway is the node that sits on the public side, so it carries a
host filter:
`pkg/sdn/gateway/services/hostfw`.

The shape is **declarative and derived, not hand-written**. The filter is
rendered from a `Ruleset` — the **listener inventory** the daemons declare from
their resolved configuration (`ListenerInventory`), the operator's `extra`
listeners for services the platform does not own (sshd on the management leg),
the WAN **peer allowances** (ESP and GRE only from named peer addresses), the
**tunnel interfaces** on which BGP (TCP 179) and BFD (UDP 3784) are admitted,
and a rate limit for ICMP with neighbour discovery always allowed. A listener
nobody declared is unreachable by construction; adding one to a daemon without
adding it to the inventory fails a test before it fails in the field.

It is **interface-scoped**: every allow names the interface it applies to, so a
port opened for the overlay is not opened on the WAN. The rendered table is one
nftables table, `inet tp_host`, with an input chain whose policy is `drop`;
nothing outside that table is ever read or written, so it composes with any
other table the host carries.

The conntrack rule (`ct state established,related accept`) excludes GRE and
ESP: once the host has sent either to an address, conntrack calls that
address's packets established, so without the exclusion an address the host
tunnels to would be admitted whether or not a peer allowance names it. Only the
peer allowance admits tunnel encapsulation.

Two layers carry it, because a daemon that starts after the network is up
leaves a window:

1. **Install time** — `Config.BaseRulesetPath` names the `.nft` file the boot
   loads (`nft -f`) before any daemon runs. The service rewrites it atomically
   on every successful reconcile, so it is always the last known-good ruleset.
2. **Runtime** — `Service.Reconcile` re-renders from the live inventory and
   replaces the table in one netlink transaction when the fingerprint changed
   or the table went missing. A failed apply is rolled back to the previous
   ruleset; a failed rollback is reported as `RollbackError` and the service
   refuses to claim health until a later reconcile succeeds.

`unfiltered:` exists for a rollout that must not lock an operator out of the
management leg before its listeners are in the inventory; the rendered ruleset
names every such interface so the exception is visible, not implicit.

## Tunnels, transports and uplinks

The gateway reaches its transit relays over point-to-point tunnels
(`pkg/sdn/tunnel`). A tunnel is a **carrier** (GRE, GRE6, IPIP) under a
**transport**: `gre` (plain), `ipsec` (the carrier
wrapped in ESP through the kernel's XFRM framework — AES-256-GCM, FIPS-approved,
keys resolved from the platform key store through a `KeyProvider`, never carried
in configuration) or `wireguard` (a kernel WireGuard interface, compiled out of
FIPS builds because its primitives are not approved). The kernel does the
cryptography; the platform does the keys, and zeroizes its copy once the kernel
holds it. Install is fail-closed — protection before carrier — and `Rekey`
rotates SAs in place so the peer can rotate in lockstep without a session drop.
A start adopts what a killed predecessor left: matching SAs are kept with their
replay state, and the SAs and policies the platform installed under SPIs or
endpoints the configuration no longer names are removed
(`tunnel.Manager.SweepIPsec`), while an IKE daemon's state is never touched.
When the last tunnel was dropped, no tunnels service starts, so `gatewayd serve`
runs the sweep itself before the gateway starts, but only when the record a
start with tunnels leaves under `--data-dir` (`tunnels-installed`) or the ESP
inventory (`ipsec-installed.json`) says there can be state to sweep, so a
gateway that never ran tunnels (BGP only, say) starts without
`CAP_NET_ADMIN`. A configuration without a `gateway:` section counts as zero
tunnels, so it sweeps too. The record goes only once every object the
inventory records is gone, whether or not the pair's outbound SA survived
the predecessor's kill
(`sweepDroppedTunnels`, `pkg/sdn/gateway/commands/serve.go`).

Each WAN uplink owns a **routing table** and `ip rule`s (`UplinkManager`): the
uplink's own addresses and every tunnel's outer endpoint pair are steered into
its table, so a tunnel sourced on one ISP never egresses through the other when
the main table's default changes. Liveness is BFD on the BGP session.

## The overlay's IPsec transport: packaging

The overlay's `ipsec` transport is not the kernel-keyed one above: it is IKEv2.
A strongSwan 6 charon negotiates each tunnel and installs the SAs, and the
platform drives it over VICI (`/run/charon.vici`, mode 0600, the platform user).
Each tunnel is **transport-mode ESP**, AES-256-GCM (`rfc4106(gcm(aes))`, 16-byte
ICV) with ESN and a 1024 replay window, under an ML-KEM-768 hybrid IKE
exchange, authenticated with certificates whose private key lives behind the
go-xkms PKCS#11 module (`pubkey` only, strict revocation). The policies require
ESP, so a tunnel without an SA carries no traffic.

platformd runs it (`sdn.overlay.ipsec`), and so does gatewayd's `overlay`
service with `gateway.overlay.ipsec` enabled
([engineering.md](engineering.md#overlay-ipsec-in-gatewayd)). Without it, a VTEP
hosted by gatewayd sends VXLAN in the clear over its underlay.

charon is a node package, not a library: the install media, the factory
image and the netboot sets carry the `trusted-platform-strongswan` and
`trusted-platform-p11-host` apks (with their OpenRC services) and
`p11-kit-server`, offline. charon reaches its key through
`p11-kit-client.so` and a glibc p11-kit **0.26+** server hosting the module,
because a Go module cannot be loaded into a musl process. How the apks are
built, the services and the version pin are in
[`docs/sdn/engineering.md`](../sdn/engineering.md) §9.6; how to put them on
media is in [`docs/installer/cli.md`](../installer/cli.md).

## Trust boundaries

1. **Internet / IoT segment → gateway.** The primary boundary. Everything
   arriving here is untrusted.
2. **Gateway → control plane.** The gateway reports state and fetches desired
   configuration (`pkg/sdn/gateway/controlplane/`, and the REST control-plane
   routes under `/api/v1/gateway`). It consumes configuration; it does not
   author it. The fetched document is a typed, closed contract
   (`gwstate.DesiredConfig`) applied declaratively by `Gateway.Apply`, and the
   outcome rides back in the telemetry snapshot.
3. **Proxy → backend.** Crossed after authentication and policy. A backend pool
   trusts that the proxy did its job, which is why the auth chain fails closed.
4. **BGP peer → gateway.** A BGP session accepts routes from an external
   speaker. Prefix filtering is the control, and it is configuration.
   No route is signed.
5. **Management VPN.** An administrator reaches management endpoints through an
   authenticated tunnel rather than being dual-homed onto a data zone
   ([docs/vpn/](../vpn/)). The section is `ManagementVPNServiceConfig` and it is
   off unless it is enabled. It cannot start in gatewayd: `buildManagementVPN`
   (`vpn_service.go`) returns `ErrRuntimeMissing`, because the gatewayd assembly
   supplies no `VPNRuntime`.
6. **The host itself.** Traffic *to* the gateway's own addresses never crosses
   the OVS pipeline; the nftables host filter (`services/hostfw`) is the only
   control in front of the daemons' listeners and the tunnel endpoints, and it
   is derived from the listener inventory rather than written by hand.

## A service section is a running backend or a refused start

`handlers.go` holds one **builder table**, `serviceBuilders`: service name →
constructor of a `backedService` (`Start`, `Stop`, `Active`, `Healthy`).
`NewGateway` walks the enabled sections in a fixed order. It registers a
`backedServiceHandler` for every name in the builder table and a
`refusedServiceHandler` for every other name. The refusal reason comes from
`serviceRefusals`, which is empty: every section has a builder, except `proxy`.

| Section | Backend the handler drives | Notes |
|---|---|---|
| `firewall` | `services/firewall` over the runtime's OVS bridge | — |
| `nat` | `firewall.NewNAT` in `services/firewall` | — |
| `nat64` | `services/nat64`, the Jool instance and its pipeline gate | refused when the kernel module is not loadable |
| `load-balancer` | `services/loadbalancer` | — |
| `hostfw` | `services/hostfw` with the listener inventory `HostRuntime` carries | — |
| none: `rib` runs with `tunnels` or `transit` | `pkg/sdn/gateway/rib` route owner for the producers the configuration enables | no service sends its routes to it yet ([supervisor.md](supervisor.md), section (d)) |
| `fhrp` | `pkg/sdn/fhrp` VRRPv3 speaker over `HostRuntime.FHRPTransport` / `FHRPProgrammer` (raw sockets and netlink when nil) | — |
| `tunnels` | `pkg/sdn/tunnel` manager, every configured tunnel ensured, rolled back on the first failure; `ipsec` and `wireguard` keys resolved through `HostRuntime.SecretResolver` | — |
| `transit` (or a `bgp` section) | `pkg/sdn/bgp` speaker with secrets resolved through `HostRuntime.SecretResolver`, every configured neighbour added | the speaker is in [docs/bgp/](../bgp/architecture.md) |
| `proxy` | registered by `gatewayd serve` assembly (`proxysvc`), not by the table | — |
| `overlay` | `modes.NewOverlayModeHandler` with runtime OVS/OpenFlow, IPAM fabric reservations, device lookup and attestation verdict reader | the handler forwards over a flow-based VXLAN port ([engineering.md §5a](engineering.md#5a-the-overlay-mode-handler-in-modes)). The config schema carries the local VTEP, underlay, access port, overlay ASN, RR peers and verdict freshness window. Admission is backed by IPAM fabric allocations plus platform attestation verdicts; revoked or failed verdicts withdraw decap. `TerminalOverlay` hands the OpenFlow table defaults to the overlay handler. |
| `edge` | `services/edge` onboarding listener on `edge.listen`: a device is challenged and admitted only on the control plane's verified verdict, through `HostRuntime.EdgeVerifier` (gatewayd: platformd's device service over the SDK); the exchange is [api.md §10a](api.md#10a-edge-onboarding-exchange) | `service-discovery` is refused by `Validate` (design only); the removed `p2p` key is refused by `LoadServeConfig`; a nil `EdgeVerifier` fails `ErrRuntimeMissing` |
| `dhcp` | `pkg/sdn/dhcp` DHCPv4 server on the section interface over `HostRuntime.DHCPAllocator` (gatewayd: platformd's IPAM over the SDK; the control plane holds every lease) | a nil `DHCPAllocator` fails `ErrRuntimeMissing` |
| `pxe` | `pkg/ipxe` boot server (HTTP and TFTP) on the section interface's address, serving the configured kernel and initrd; with `dhcp` on the same interface the DHCP offer points PXE clients at it | — |
| `inspection` | the backend `HostRuntime.Inspection` builds, once for each start; the section inspects nothing itself | not implemented: the gatewayd assembly supplies no backend, so an enabled section fails `ErrRuntimeMissing` at start ([docs/gateway-inspection/](../gateway-inspection/)) |
| `management-vpn` | `services/vpn` admission service over the planes and collaborators `GatewayRuntime.VPN` carries, and its mTLS admission listener on `management_vpn.listener`, opened after the service starts and closed first on stop, in the process that runs the service (the supervised `vpn` child under a `process:` supervisor, `gatewayd serve` otherwise); enrolments and tenant posture policies arrive as the desired-config `vpn` section | not implemented: the gatewayd assembly supplies no `VPNRuntime`, so the service fails `ErrRuntimeMissing` at start |
| `vpn-wireguard` | the WireGuard hub plane of the management VPN | built when the management VPN offers `wireguard` with a key reference and an address |

A `backedServiceHandler` builds its backend on `Start` and drops it on `Stop`,
so `IsActive` is true exactly while a backend exists and `Health` is the
backend's own answer. A `refusedServiceHandler` fails `Start` with
`ErrServiceUnavailable{Service, Reason}`; `Gateway.Start` surfaces it as
`ErrStartupFailed{Phase: "service-start"}` and rolls back what already started.
**An enabled section the gateway cannot run stops the daemon with the reason
in the log; it never reports as running.**

The builders need host resources the OVS runtime does not model — the host
filter's listener inventory and applier, the tunnel manager, the BGP server
and the secret resolver. Those travel in `GatewayConfig.Host`
(`HostRuntime`, `yaml:"-"`), assembled by `gatewayd serve` from the resolved
configuration: the proxy listeners become the host filter's inventory
(`ProxyListenerInventory`), so a port the proxy binds is a port the filter
admits and nothing else is. A `HostRuntime` field left nil takes the
production default (the netlink applier, a real tunnel manager, an in-process
GoBGP server); tests inject fakes through the same fields. The secret resolver
is the one exception with no production default: it is the platform secret
store from the `secret-store:` section, and where it is absent a service that
names a reference fails closed rather than running unauthenticated.

## The supervisor seam: a section can be a handler for a child process

`gatewayd serve` is the supervisor. [supervisor.md](supervisor.md) describes the
process model in full: the eleven processes, their privileges, the restart policy
and the IPC.

The same registration walk has a third mode. When `GatewayConfig.Supervisor` is
set (the `process:` section, `enabled: true`), every enabled section whose
process the supervisor `Supervises` registers a `supervisedServiceHandler`
instead. The builder table is not consulted for it, because the service is built
inside a child process (`gatewayd service run <process>`) and this process only
relays:

| Call | What it does under a supervisor |
|---|---|
| `Start` | asks the supervisor to bring the owning child process up and the service active inside it |
| `Stop` | releases the service; the child stops once none of its services remain |
| `IsActive` | the child's own verdict, read over the IPC — never a bool this process set |
| `Health` | `ErrServiceUnhealthy{Service, Cause}` when the child is down, over its restart budget, or reports the service unhealthy |

The `proxy:` section is gatewayd's own and not a gateway section, so
`BuildGateway` registers its relay directly (`RegisterSupervisedService`).

If the supervisor itself dies, the kernel kills every child with `SIGKILL`, so
the datapath never runs its withdraw path. Its flows stay in place for the
successor to adopt: cookie-scoped reconcile for the flow tables, `hostfw`
replaced in one transaction, and a matching GRE carrier, WireGuard device or
IPsec SA kept. See [engineering.md](engineering.md). A planned stop withdraws
them.

Under a supervisor, `Gateway.Apply` forwards the whole desired document to the
supervisor and records the state the children report. It reconciles nothing
locally. A failed apply keeps the version and applied time of the last document
every child applied: a document the `datapath` child applied but the `vpn` child
refused is not applied, so the same document is retried. The supervisor keeps the
document and re-sends it to a relaunched child, which reconciles its flows
from it. The parent installs no base pipeline: `Runtime` is nil there
because the datapath child holds the OVSDB connection and owns the bridge.

A child hosts only its own process's services (`GatewayConfig.HostedServices`):
it builds no OVS runtime unless it hosts a datapath service (the overlay
included), dials platformd for overlay admission only when it hosts the
overlay, and builds no trust resolver or proxy handler unless it hosts the
proxy.

The parent's telemetry snapshot does not lose what a child holds: its `bgp`
section comes from the routing child's own snapshot, read over the control
socket. When the child cannot be read, the section keeps its configured fields
and says why in `bgp.error` (`ErrSupervisedSnapshot`) instead of showing a
speaker with no peers.

`ServiceReports()` is the one place liveness is collected: one
`{Name, Active, Health}` per registered handler in registration order. The
snapshot's per-component health is derived from it, and the IPC's `Status`
returns it verbatim, so parent and child describe a service the same way.

## The supervisor <-> service-process contract

`pkg/sdn/gateway/ipc` is that IPC: gRPC over one Unix socket per child process.
There is no token and no certificate. A server admits the supervisor and a peer
process by the identity of the process itself (its pidfd), which the kernel
verifies. The table of services, methods and admitted callers is in
[supervisor.md](supervisor.md#f-the-ipc-seam-over-the-platform-local-transport).

`GatewayServicesService` is how platformd reaches the load balancer, NAT64
and perf: every API read and every control action is a live call on the
`datapath` child, never the `Snapshot`, which is telemetry. The child serves the
gateway's own load balancer and NAT64 and a perf service on the runtime's OVS
client; any other process, or a child without an OVS client for perf, refuses
with `ErrServiceNotActive`. A service's refusal comes back in the response as a
`ServiceRefusal` class the caller rebuilds into the same typed or sentinel error
(`loadbalancer.ErrVIPNotFound`, `*perf.ErrBridgeUnavailable`, ...). An RPC error
means the child did not answer: the caller gets `*ipc.ErrServiceUnreachable`,
which unwraps to `*gateway.ErrServiceNotActive`, so the APIs answer
"unavailable".

`VPNPlaneService` is the VPN `DataPlane` seam carried across the socket
([docs/vpn/architecture.md](../vpn/architecture.md)). The `wireguard` child owns
the WireGuard hub (non-FIPS builds) and installs, renews or removes a leased peer
on it, so the `CAP_NET_ADMIN` the plane needs stays in that child and the `vpn`
child holds no capability. No process hosts a MASQUE plane: that plane is not
implemented in gatewayd. A plane's refusal comes back in the response as a typed class
(invalid request, peer key invalid, peer conflict, not started, lease not
found, unavailable); an RPC error means the child did not answer, and the
caller treats it as a refusal.

Each socket is mode `0660` in the service group. It inherits that group from the
supervisor's setgid `runtime-dir`, because a kernel-class child is not in the
service group and could not change the socket's owner itself.

`Policy` is the admission table per method. An RPC for a method it does not name
is refused (`ErrUnknownService`), so the policy fails closed. The `vpn` process
can install, renew, reconcile or remove VPN peers, and cannot send a desired
document that rewrites the firewall, NAT or tunnels.

Structured documents ride as JSON inside the messages:
`gwstate.Snapshot` and `gwstate.DesiredConfig` are already the schema the
control plane, the reporter and the reconciler share, and both ends of the
socket are the same binary — redeclaring them in proto would be a second schema
to keep in step. `ApplyDesired` returns the child's reconciliation state
**beside** its apply error rather than only failing, so a partial apply is still
reportable.

## The base OpenFlow pipeline is the runtime's

Every datapath service — the firewall into the conntrack tables (20/21), NAT
into table 25, the load balancer into tables 26, 28 and 29 — gates traffic out of
**table 10**, and relies on something having routed table 0 into table 10
first. `GatewayRuntime.EnsurePipeline` (`pkg/sdn/gateway/pipeline.go`) installs
that hand-off, from `Gateway.Start` before any service handler starts, and
`RemovePipeline` removes it after the last service stops. It is not a
`ServiceHandler`.

| Property | Value |
|---|---|
| Flows | table 0 → `goto_table:10`, table 10 → `goto_table:30`, table 20 → `goto_table:30`, table 30 → terminal; all **priority 0**, so a platformd flow in table 0 still wins its match and a service gate or divert still outranks the default. The table-20 flow is the miss for the conntrack gate every datapath service routes into: it belongs to the pipeline so that no service can delete it from under another |
| Cookie | `CookiePipeline` `0xF1BE0000…` under the gateway's `0xF1BE` owner prefix |
| Terminal | `normal` by default — traffic no service claims is switched as on a plain bridge. `overlay` is runnable when the overlay service is enabled and the runtime injects OVS/OpenFlow, IPAM, device lookup and verdict dependencies; gatewayd then hands the overlapping table defaults to the overlay handler |
| `fail_mode` | held at **`secure`** while the pipeline is installed, restored on removal — a controller loss must not fall back to `NORMAL` around the firewall. On a bridge with no configured controller, Open vSwitch **flushes every flow** when `fail_mode` changes (`connmgr_set_fail_mode`), so the mode is set *before* the pipeline is installed and only when it differs. A bridge provisioned `secure` — the mode `docs/sdn/cli.md` prescribes — is never flushed by gatewayd; one provisioned `standalone` loses every flow on it, platformd's included, when gatewayd starts and again when it stops |
| Ownership | recorded in the bridge's `external_ids` (`tp-pipeline-owner=gatewayd:<id>`, `tp-pipeline-terminal`); a bridge another gateway holds is refused (`ErrPipelineOwned`); a crashed gateway's own stale record is reclaimed |
| When | only when a datapath service (firewall, NAT, NAT64, load balancer, overlay) is enabled and a runtime is injected; a proxy-only or telemetry-only gateway leaves the bridge untouched |

**platformd's flows on the same bridge.** platformd programs per-port admission
flows that end in the terminal `normal`. Handing them to the gateway pipeline is
not implemented: `zoneflows.TerminalForBridge` reads the pipeline owner from the
bridge's `external_ids`, and platformd logs that owner and keeps `normal`. A flow
that points at table 10 would drop the port's traffic when gatewayd stops and
empties the table. See [`docs/sdn/architecture.md`](../sdn/architecture.md) §Trust boundaries.

## High availability

A site's hosts point at one first-hop address per segment, and a gateway pair
must be able to hold it. The mechanism depends on the segment:

- **Plain L2 segments** (the environment VLANs the gateway serves, plus
  transit; see [`../architecture/reference-network.md`](../architecture/reference-network.md))
  — **VRRPv3** (RFC 5798), `pkg/sdn/fhrp`. One protocol for IPv4 and
  IPv6, one group per virtual router ID and family: the address owner
  (priority 255) or the highest priority is master, advertises every
  `advert-interval-cs` centiseconds to 224.0.0.18 / ff02::12 with TTL 255, and
  holds the virtual addresses; backups take over when
  `3 × Master_Adver_Interval + Skew_Time` passes without an advertisement, or
  after `Skew_Time` when the master announces its release (priority 0). A
  takeover programs the addresses over netlink and announces them with a
  gratuitous ARP / unsolicited neighbour advertisement. Preemption and accept
  mode are per group. The state machine is pure and clock-injected
  (`fhrp.Group`), the sockets and address programming sit behind
  `fhrp.Transport` and `fhrp.Programmer`, and the speaker (`fhrp.Speaker`)
  has the gateway service shape (`Start/Stop/Active/Health`). gatewayd runs
  it as the `fhrp` service in the `datapath` process.
- **Overlay segments**, which include the public address block (`public` is
  an overlay, not a VLAN) — the **EVPN distributed anycast gateway** (RFC 9135)
  the overlay pipeline programs per VNI in
  `pkg/sdn/gateway/modes/overlay_flows.go` (`flowBuilder.segment`): every
  gateway answers for the segment's gateway MAC/IP locally, so there is no
  election to run.

The duplicate-address guard (`pkg/sdn/arp`) has an option for an address a pair
shares (`arp.WithSharedAddress`). Nothing in the gateway passes it.

**Not implemented:** NAT/conntrack state replication between the pair
(sessions re-establish after a takeover) and any Raft-coordinated VIP takeover.
`pkg/sdn/cluster/gateway_partitions.go` declares partition keys for such a
design; nothing references them.

## Telemetry is one document, derived from the services

Everything a gateway programs is visible without a shell on the box, through
one document: `gwstate.Snapshot`. The gateway assembles it from its own
services — the BGP speaker's session table, the tunnel manager's links and
uplink tables, the host filter's applied ruleset, the NAT plan, the base
pipeline — and four consumers read that one document:

| Consumer | Path |
|---|---|
| Control plane | `POST /api/v1/gateway/telemetry` on the reporter's tick, cached in the state store, read back at `GET /api/v1/gateway/state[/{id}]` |
| gRPC / Unix / QUIC / MCP | `GetGatewaySnapshot` / `ListGatewaySnapshots`, served from that store on a control plane and from the live gateway on a node that runs one |
| WebUI | Networking → Gateway, fleet table plus the per-gateway datapath detail |
| Prometheus | the gatewayd `metrics:` endpoint, a pull collector over the same snapshot |

One derivation means the four cannot disagree. The two rules that make the
document trustworthy — an unrun section is **absent** rather than zeroed, and
an unreadable section is **omitted and logged** rather than guessed — are in
[`engineering.md`](engineering.md) §8 with the per-section provenance table.

## What this feature deliberately does not do

- **It does not serve the composed platform SDK.** Gateways terminate and route.
- **It does not decide token authorization.** It validates broker tokens offline.
- **It does not implement the P2P trusted network.** The network is the
  letstrust.net project ([docs/p2p/](../p2p/README.md)).
- **It does not own the port authentication state machine.** That is SDN —
  [`docs/sdn/`](../sdn/).
- **It is not configured by `GatewayMode`.** See above.
