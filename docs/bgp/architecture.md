# BGP Speaker — Architecture

> **Status: NORMATIVE** · Scope: `pkg/sdn/bgp/` and the gatewayd services that run it · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. Problem

A gateway needs two things from BGP:

- **Transit sessions.** The gateway holds BGP sessions to upstream routers so
  it can learn their routes, and can originate one anycast prefix to them.
- **An overlay control plane.** VTEPs need EVPN (RFC 7432, RFC 8365) to tell
  each other which MACs, MAC/IP bindings and VNIs sit behind them.

`pkg/sdn/bgp` is one speaker library that serves both. It wraps GoBGP
`v4.9.0` (`github.com/osrg/gobgp/v4` in `go.mod`). The platform does not
encode BGP itself; EVPN routes are built and parsed with GoBGP's constructors
(`pkg/sdn/bgp/evpn_codec.go`).

## 2. Who runs a speaker

| Role | Speakers | Evidence |
|---|---|---|
| Gateway (`gatewayd`) | Up to two: the **transit speaker** and the **overlay EVPN speaker** | `bgp.NewSpeaker` has exactly two production callers, both in `pkg/sdn/gateway/handlers.go`: `transitBackend.Start` and `overlayBackend.overlayEVPN` |
| Control plane (`platformd`) | None | The BGP verbs answer from gatewayd's `routing` process, which `gatewayBackendOptions` (`pkg/api/daemon/gateway_backends.go`) reaches over its local socket ([api.md](api.md)) |
| Switch | None | Only gateway templates have a `bgp:` or `rr-peers:` key: `gatewayd.yaml` and `gateway.yaml` in the `supermicro/x10` and `raspberrypi/rpi4` profiles under `configs/platform/templates/dedicated/` |

**The platform ships no route reflector.** A speaker reflects to a peer marked
`route-reflector-client`, but no shipped template configures one. The
overlay's `rr-peers` name reflectors the operator runs; the templates name one
`cp-01-rr`, and nothing in this repository starts a speaker on a control-plane
node.

### What enables each speaker

- **Transit.** The `gateway.bgp:` section. The transit service is on when
  `bgp:` is present or `transit.enabled` is set. Without `bgp:`, the builder
  (`buildTransit`) refuses with `ErrServiceUnavailable` "the transit service
  needs a bgp: section".
- **Overlay EVPN.** The overlay service's `rr-peers` list. An empty list means
  no speaker (`overlayBackend.overlayEVPN`). The overlay ASN must be a private
  2-octet ASN, 64512–65534 (`bgp.MinOverlayASN`, `bgp.MaxOverlayASN`).

## 3. Shape

```mermaid
graph LR
    subgraph gatewayd
        T["transit speaker<br/>bgp: section<br/>listens on 179"]
        A["anycast owner<br/>anycast: section"]
        O["overlay EVPN speaker<br/>rr-peers<br/>outbound only"]
        E["EVPNManager"]
        H["OverlayModeHandler<br/>(OVS data plane)"]
        S["snapshot + metrics"]
    end
    ISP["upstream routers"] <-- "BGP ipv4/ipv6 unicast" --> T
    RR["operator's route reflectors"] <-- "iBGP l2vpn-evpn" --> O
    A -- "originate / withdraw" --> T
    O --- E
    E -- "route handler" --> H
    H -- "JoinVNI / AdvertiseMACIP / AdvertisePrefix" --> E
    T --> S
```

- The **transit speaker** listens on `listen-port` (default 179) and holds the
  sessions under `bgp.peers`.
- The **anycast owner** (`startAnycast`, `pkg/sdn/gateway/anycast_service.go`)
  runs beside the transit speaker when the `anycast:` section is set.
- The **overlay EVPN speaker** is built in code, not from a `bgp:` section. It
  is `OutboundOnly`: it dials from the local VTEP address, and its router ID is
  that address. It carries only the EVPN family, and its neighbors are the
  `rr-peers`. It does not listen, because the transit speaker owns port 179.
- The **EVPNManager** (`bgp.EVPNManager`) owns the VTEP's EVPN state. The
  overlay handler (`modes.OverlayModeHandler`) builds it and registers for
  imported routes.

## 4. Routes it originates

| Speaker | Originates | Evidence |
|---|---|---|
| Transit | The one prefix in `anycast:`, while its gates pass. Nothing without that section | `transitBackend.Start` → `startAnycast` → `anycast.SpeakerRouter` → `Speaker.AddPath` |
| Overlay EVPN | Type-3 for each joined VNI; Type-2 for each locally learned MAC/IP; with an L3VNI, Type-5 for each routed VNI's subnet | `OverlayModeHandler.AddVNI` → `EVPNManager.JoinVNI`, then `AdvertisePrefix`; `LearnMAC` → `AdvertiseMACIP` |

- The anycast gates are the device's attestation verdict, an announce permit
  (or `no-permit: true`), route origin validation when `rpki:` is set, and the
  health checks. They are described in
  [Originating an anycast prefix](../gateway/user.md#originating-an-anycast-prefix-anycast).
- `announce:` originates nothing. It is the default export allowlist for peers
  without an `export-allow` (`Speaker.policySet`).
- `TransitManager` can announce transit prefixes, but nothing constructs it in
  production.

## 5. Sessions, families and policy

- **Address families.** `ipv4-unicast`, `ipv6-unicast` and `l2vpn-evpn`, per
  peer.
- **Policy.** RFC 8212: every peer's import and export default to reject.
  There are two global policies, `tp-import` and `tp-export`. They are
  assigned to the global RIB with a reject default (`globalAssignments`),
  because GoBGP ignores per-peer policy on anything but a route-server client.
  Per-peer statements match on a neighbor set. EVPN routes are admitted by
  route target, not by prefix.
- **Authentication.** MD5, or no authentication. TCP-AO is configurable but
  refused when a peer is added ([engineering.md §4](engineering.md#4-authentication-and-secrets)).
- **Failure detection.** Optional single-hop BFD per peer. Graceful restart is
  on unless disabled.

## 6. Rejected alternatives

- **One speaker for both roles.** The overlay speaker runs in a different ASN
  (the private overlay ASN) from a different source address (the VTEP), so it
  is a second speaker that only dials out.
- **Per-peer GoBGP policy.** GoBGP ignores it for non-route-server peers, so
  the policy is global and conditioned on the neighbor.
- **GoBGP VRFs for EVPN.** EVPN routes go into the global RIB with an explicit
  RD and route targets. The manager decides import from the route targets of
  the VNIs it has joined ([engineering.md §7](engineering.md#7-evpn)).
- **Hand-rolled BGP or EVPN encoding.** Rejected in favour of GoBGP's native
  constructors.

## 7. Component boundaries

| Component | Owns | File |
|---|---|---|
| `bgp.Speaker` | GoBGP server lifecycle, peers, policy, paths, event watch | `pkg/sdn/bgp/speaker.go` |
| `bgp.EVPNManager` | EVPN RD/RT, Type-2/3/5 origination and import, MAC mobility | `pkg/sdn/bgp/evpn.go` |
| `transitBackend` | Transit speaker and anycast owner lifecycle as a gatewayd service | `pkg/sdn/gateway/handlers.go` |
| `startAnycast` | The anycast owner: originate and withdraw for the one prefix | `pkg/sdn/gateway/anycast_service.go` |
| `overlayBackend.overlayEVPN` | Overlay speaker construction | `pkg/sdn/gateway/handlers.go` |
| `GatewayService` (BGP verbs) | The operator API on `platformd`, which calls gatewayd's `routing` process | `pkg/api/daemon/gateway_bgp_grpc.go` |

These are library code with no production caller:

- `NewDampeningManager` (`pkg/sdn/bgp/dampening.go`);
- `NewPeerManager` (`pkg/sdn/bgp/peer.go`);
- `NewTransitManager` (`pkg/sdn/bgp/transit.go`);
- the overlay package's `WithBGPSpeaker` / `WithEVPNManager`
  (`pkg/sdn/overlay/options.go`).

## 8. Data flow

1. gatewayd starts the transit service. `transitBackend.Start` resolves the
   peer secrets, starts the speaker, adds each peer, and starts the anycast
   owner when `anycast:` is set.
2. The overlay service starts its speaker, then builds the overlay handler
   with an `EVPNManagerConfig`, then joins every configured VNI
   (`joinOverlayVNIs`). Each join originates a Type-3 route.
3. A received EVPN path is decoded and, if its route target belongs to a
   joined VNI, passed to the overlay handler's `handleEVPNRoute`, which
   programs OVS. With overlay IPsec on, the handler also reports each
   flood-list change to the IPsec controller as a Type-3 route
   (`ipsec.Controller.HandleEVPNRoute`).
4. The gateway snapshot reads the transit speaker's peers
   (`Gateway.collectBGP`). The metrics collector exports them
   ([engineering.md §9](engineering.md#9-observability)).

## 9. Trust boundaries

- **Session secrets.** MD5 keys and TCP-AO master keys are configured as
  references (`auth-key-ref`, `master-key-ref`), never as values. They are
  resolved at start through the gateway's secret resolver
  (`BGPConfig.ResolveSecrets`).
- **Received routes.** Upstream routes are admitted only by the import
  allowlist, unless the peer sets `import-default-accept`. EVPN routes are
  admitted only by route target. Each session has a per-family prefix limit,
  and the session is torn down at the limit.
- **The control-plane API.** BGP verbs need an `admin` of the system tenant
  and `sdn:read` or `sdn:write` ([api.md](api.md)). `platformd` checks the caller's permission before it
  calls the gateway. The `routing` process admits root and the user IDs in
  `process.platform-uids`.

## 10. What it does not do

- It does not originate the prefixes in `announce:` (§4).
- It does not run a route reflector role in any shipped template (§2).
- It does not program these decoded keys:
  - the global `families`;
  - `multipath`;
  - `dampening`, `dampening-half-life` and `dampening-max-suppress`, which are
    validated only;
  - `capabilities`;
  - `tier`, which is validated only.

  See [engineering.md §5](engineering.md#5-configuration).
- It does not authenticate with TCP-AO. GoBGP v4.9.0 cannot bind a keychain to
  a neighbor, so `Speaker.AddPeer` refuses the peer.
- It does not implement three-tier speakers or route signing.
