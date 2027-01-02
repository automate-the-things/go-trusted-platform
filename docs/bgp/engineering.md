# BGP Speaker — Engineering

> **Status: NORMATIVE** · Scope: `pkg/sdn/bgp/` and the gatewayd services that run it · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

All paths are relative to `pkg/sdn/bgp/` unless they say otherwise.

## 1. Exported surface

### Speaker (`speaker.go`)

| Symbol | Behaviour |
|---|---|
| `NewSpeaker(cfg, logger, opts...)` | Builds a speaker. The options are `WithPeerStateCallback`, `WithRouteReceivedCallback`, `WithBGPServer` and `WithRouteOwner` |
| `Start` | Starts GoBGP, then sets up the global config, graceful restart, keychains, policies and policy assignments. It adds no peers and originates no paths. A second call returns `ErrSpeakerAlreadyRunning` |
| `Stop` | Stops BGP and the server. On a stopped speaker it returns `ErrSpeakerNotStarted`. A `StopBgp` failure is logged, not returned |
| `AddPeer` / `DeletePeer` / `GetPeer` / `ListPeers` / `GetPeerState` | Neighbor management |
| `ResetPeer` / `EnablePeer` / `DisablePeer` | Session control. A soft reset names its `ResetDirection`: `ResetBoth`, `ResetInbound` or `ResetOutbound`. A hard reset ends the session, whatever the direction |
| `AddPath` / `DeletePath` / `GetRIB` | RIB access |
| `WatchEvent` | Best-path and peer event stream |
| `GetServerInfo` / `IsStarted` / `Config` | Introspection |

### Route owner (`rib_producer.go`)

- `RouteOwner` is the owner of the kernel's routes as the speaker calls it. The
  `rib` service satisfies it, in the same process or behind its socket.
- `WithRouteOwner(owner)` makes the speaker a producer of routes (§2). gatewayd
  sets it on the transit speaker. The overlay speaker has no route owner.

### EVPN (`evpn.go`, `evpn_rt.go`)

- `NewEVPNManager`, `Start`, `Stop`, `RegisterHandler`;
- `JoinVNI`, `LeaveVNI`;
- `AdvertiseMACIP`, `WithdrawMACIP`;
- `AdvertisePrefix`, `WithdrawPrefix`;
- `LookupMACForIP`, `RemoteMAC`, `RemoteVTEPs`, `ReplayVTEP`, `ActiveVTEPs`,
  `RouteDistinguisher`;
- `AutoRouteTarget` (`evpn_rt.go`);
- `MinOverlayASN` / `MaxOverlayASN`: 64512 / 65534 (`evpn_rt.go`).

### Library code with no production caller

- `NewDampeningManager` (`dampening.go`);
- `NewPeerManager` (`peer.go`);
- `NewTransitManager` (`transit.go`).

They are tested in the package but nothing in gatewayd or platformd builds
them. `NewRPKIValidator` (`rpki.go`) is built by gatewayd's anycast owner
(`startAnycast`) when the `anycast:` section has `rpki:`.

## 2. Invariants

- **Policy rejects by default** (RFC 8212). Both global policies, `tp-import`
  and `tp-export`, are assigned with a reject default (`globalAssignments`).
  A peer exchanges only what its allowlists admit (`Speaker.policySet`).
- **Policy is global, conditioned on the neighbor.** GoBGP stores per-peer
  policy only for route-server clients, so a per-peer assignment would filter
  nothing.
- **`announce:` is a default, not an origination.** When a peer has no
  `export-allow`, the `announce` prefixes become its export allowlist.
  Nothing announces them.
- **One owner originates a transit prefix.** With an `anycast:` section, only
  the anycast owner calls `AddPath` and `DeletePath` for its prefix
  (`anycast.SpeakerRouter`). An `announce` prefix that overlaps it is refused
  with `ErrAnycastConfigInvalid`.
- **A learned route is advertised only while it is installed.** With a route
  owner, the export statements of a peer accept a learned unicast prefix only
  while the owner's feed names it installed and the peer's export allowlist
  admits it (`installedFor`). A path the speaker originates itself needs the
  allowlist alone. `export-default-accept` drops the allowlist, not the
  condition on the installed routes.
- **The condition stands before the first session.** `Start` installs the
  policies with an empty set of installed routes, and peers are added after it.
- **One reset for a batch.** The export gate (`exportGate`) gathers the changes
  of one second (`exportGateWait`), sets the policies once and then asks GoBGP
  for one outbound soft reset of all peers. A reset that fails is tried again.
  The peers are sent again what they already hold.
- **The speaker hands over its best paths only.** A learned route goes to the
  main table with one next hop, and as an internal route when its peer has the
  speaker's own ASN. A path without a next hop the kernel can use is logged and
  not handed over (`learnedRoute`).
- **An outbound-only speaker opens no listener.** `OutboundOnly` sets GoBGP's
  listen port to -1. A passive peer on such a speaker is refused with
  `ErrPassivePeerWithoutListener` by `BGPConfig.Validate` and again by
  `AddPeer`.
- **Secrets are references.** `AuthKey` and `MasterKey` carry `yaml:"-"`.
  They are filled only by `BGPConfig.ResolveSecrets`. The transit service runs
  it on a private copy (`cloneBGPConfig`), so the shared config keeps only the
  references.
- **A refused peer stops the speaker.** If one `AddPeer` fails, gatewayd stops
  the speaker it just started and returns the error. This holds for transit
  (`transitBackend.Start`) and overlay (`overlayBackend.overlayEVPN`).

## 3. Errors

All are typed values in `errors.go`.

| Error | Raised when |
|---|---|
| `ErrSpeakerNotStarted` | An operation runs on a stopped speaker |
| `ErrSpeakerAlreadyRunning` | `Start` runs twice |
| `ErrDampeningActive` | A local advertisement of a MAC frozen by MAC mobility |
| `ErrPeerNotFound` | A peer operation names an unknown neighbor |
| `ErrConfigurationInvalid` | Config validation |
| `ErrRouteTargetInvalid` / `ErrInvalidVNI` | `AutoRouteTarget` input out of range; `ErrRouteTargetInvalid` also for a route target in a policy that does not parse |
| `ErrPrefixInvalid` | A prefix does not parse |
| `ErrRouteDecodingFailed` / `ErrTreatAsWithdraw` | Received EVPN path rejected or withdrawn (§7) |
| `ErrRouteAdvertisementFailed` | A local advertisement failed |
| `ErrRouteWithdrawalFailed` | A local withdrawal failed |
| `ErrUnsupportedRouteType` | Received Type-1 or Type-4 |
| `ErrVNINotJoined` | `LeaveVNI` / `AdvertiseMACIP` / `AdvertisePrefix` / `WithdrawPrefix` on a VNI not joined |
| `ErrPeerOperationFailed` / `ErrServerOperationFailed` | A GoBGP call failed |
| `ErrAuthTypeUnavailableInFIPS` | MD5 in a FIPS build (§4) |
| `ErrAuthSecretRequired` | MD5 without `auth-key-ref`, or `tcp-ao` without `keychain` |
| `ErrDuplicateKeychain` / `ErrKeychainNotFound` | Keychain validation |
| `ErrPassivePeerWithoutListener` | Passive peer on an outbound-only speaker |
| `ErrSecretResolverRequired` / `ErrSecretResolutionFailed` / `ErrSecretEmpty` | Secret resolution |
| `ErrBFDIntervalTooShort` | A BFD interval below 50 ms |
| `ErrResetDirectionUnknown` | `ResetPeer` with a `ResetDirection` that does not exist |
| `ErrRouteFeedGap` | The feed of installed routes skips a message. The producer opens the feed again (§8) |
| `ErrTCPAOSessionBindingUnsupported` | `AddPeer` of a `tcp-ao` peer (§4) |
| `ErrLocalPrefInvalid` / `ErrPrependInvalid` / `ErrCommunityInvalid` / `ErrAttributeDirectionInvalid` | Attribute policy validation |

gatewayd wraps speaker failures in its own service errors:

- `ErrServiceUnavailable`: no `bgp:` section, or an overlay ASN above 65535;
- `ErrServiceAlreadyActive`: transit started twice;
- `ErrServiceStartFailed`: any start error;
- `ErrServiceNotActive`: a health check on a stopped or unhealthy service.

## 4. Authentication and secrets

| `auth-type` | Behaviour |
|---|---|
| `none` | No authentication |
| `md5` | RFC 2385. Requires `auth-key-ref`. Refused in FIPS builds with `ErrAuthTypeUnavailableInFIPS` (`md5SessionAuthPermitted`, switched by `auth_fips.go` / `auth_nofips.go`) |
| `tcp-ao` | RFC 5925. Requires `keychain`, naming a `keychains` entry. **`AddPeer` refuses it** with `ErrTCPAOSessionBindingUnsupported`, because GoBGP v4.9.0 cannot bind a keychain to a neighbor |

`auth-type` also accepts `tcpao` and `tcp_ao`; an empty value is `none`.

Secret flow in gatewayd's transit service (`transitBackend.Start`):

1. The config is cloned (`cloneBGPConfig`).
2. `defer zeroizeBGPSecrets(cfg)` is armed before resolution, so a resolution
   that fails halfway still wipes the TCP-AO master keys it filled.
3. `ResolveSecrets` fills `AuthKey` and `MasterKey` from the references.

The overlay speaker arms the same wipe before it resolves its secrets. One
limit remains: GoBGP takes an MD5 password as a Go string, which cannot be
wiped. See also [protected memory](../security/protected-memory.md).

## 5. Configuration

The transit speaker reads `gateway.bgp:`, decoded into `bgp.BGPConfig`. The
overlay speaker is built from the overlay section's `overlay-asn` and
`rr-peers` (`OverlayServiceConfig`), each peer a `NeighborConfig`. The
`anycast:` section is `AnycastConfig`; its keys are in
[Originating an anycast prefix](../gateway/user.md#originating-an-anycast-prefix-anycast).

### `bgp:` (BGPConfig)

| Key | Default | Effect |
|---|---|---|
| `router-id` | — | Required, a valid non-unspecified IPv4 (`ErrInvalidRouterID`) |
| `asn` | — | 1–4294967295 (`ErrInvalidASN`) |
| `listen-port` | 179 | The listen port |
| `listen-addresses` | all | Programmed |
| `graceful-restart` | on | `*bool`; only an explicit `false` disables it. Programmed globally and per peer |
| `graceful-restart-time` | 120 s | How long a peer keeps the routes of a restarting speaker |
| `route-reflector` | false | Uses `cluster-id` on `route-reflector-client` peers; without it such a peer is reflected to under the router ID |
| `cluster-id` | — | Required as an IPv4 dotted quad when `route-reflector` is set |
| `announce` | empty | `ipv4` / `ipv6` prefix lists. They are the default export allowlist only (§2) |
| `peers` | — | The neighbor list (`Neighbors` field) |
| `keychains` | — | TCP-AO keychains (§4) |
| `tier` | — | **Validated only.** `backbone`, `datacenter`, `coordinator`, or empty |
| `capabilities` | — | **Decoded, not programmed.** Keys `evpn`, `ipv4-unicast`, `ipv6-unicast`, `rpki-validation`, `announce-ipv6-block`, `announce-ipv4-block` |
| `multipath` | — | **Decoded, not programmed** |
| `families` | — | **Decoded, not programmed** globally; the per-peer `families` is what counts |
| `dampening`, `dampening-half-life`, `dampening-max-suppress` | — | **Validated only** |

`OutboundOnly` and `SessionSource` have `yaml:"-"`. Only the
overlay speaker sets them, in code.

### `peers[]` and `rr-peers[]` (NeighborConfig)

| Key | Default |
|---|---|
| `name`, `description` | — |
| `address` | required (`ErrInvalidPeerAddress`) |
| `asn` | required (`ErrInvalidPeerASN`) |
| `auth-type`, `auth-key-ref`, `keychain` | `none` (§4) |
| `hold-time` | 90 s, also for 0; otherwise at least 3 s (`ErrInvalidHoldTime`) |
| `keepalive-interval` | 30 s |
| `connect-retry` | 120 s |
| `passive` | false |
| `route-reflector-client` | false |
| `ebgp-multihop` | 0: the peer is directly connected. Any other value is the TTL of the session's packets |
| `families` | `ipv4-unicast`/`ipv4`, `ipv6-unicast`/`ipv6`, `evpn`/`l2vpn-evpn`; merged with the booleans `ipv4-unicast`, `ipv6-unicast`, `evpn` |
| `remove-private-as` | false |
| `admin-down` | false |
| `bfd` | off (below) |
| `max-prefixes` | 1000 per unicast family |
| `max-evpn-prefixes` | 100000 |
| `policy` | reject both ways (below) |

The defaults are applied in `NeighborConfig.Validate`. `hold-time`,
`keepalive-interval`, `connect-retry` and `graceful-restart-time` are whole
numbers of seconds, written without a unit (`hold-time: 90`). The BFD intervals
and the dampening times are durations (`300ms`).

At the prefix limit GoBGP shuts the session down. It logs a warning at 80%
(`prefixLimitWarnPct`).

### `bfd:` (BFDConfig)

| Key | Default |
|---|---|
| `enabled` | false |
| `port` | 3784 |
| `desired-min-tx-interval`, `required-min-rx-interval` | 300 ms; minimum 50 ms (`ErrBFDIntervalTooShort`) |
| `detection-multiplier` | 3 |

### `policy:` (PeerPolicyConfig)

| Key | Effect |
|---|---|
| `import-allow`, `export-allow` | Unicast `PrefixMatch` lists: `prefix`, `max-length`. An entry matches its exact prefix; `max-length` also admits longer prefixes up to that length |
| `import-route-targets`, `export-route-targets` | EVPN route-target allowlists in `as:value` or `<ipv4>:value` form (§7). With an AS above 65535 or an IPv4 address, the value is at most 65535 |
| `import-default-accept`, `export-default-accept` | Turn the default from reject to accept for that peer |
| `import`, `export` | Attribute actions (`attributes.go`): `local-pref`, `med`, `prepend` (`count`, `asn`), `communities` and `large-communities` (`action`, `values`). Direction rules are in `validateAttributeDirections` |

### `keychains:` (TCPAOKeychainConfig)

`name`, `keys`. Each key has `send-id`, `receive-id`, `algorithm`
(`hmac-sha256-128` by default, `hmac-sha256-96`, `aes-128-cmac-96` or
`hmac-sha1-96`), `master-key-ref` and `exclude-tcp-options`.

### The overlay speaker

`overlay-asn` must be 64512–65534. A `passive` rr-peer is refused, because the
speaker does not listen. gatewayd builds the speaker
(`overlayBackend.overlayEVPN`) with:

- the router ID and session source set to the local VTEP;
- the ASN set to `overlay-asn`;
- `OutboundOnly`;
- the `evpn` capability and family only;
- the `rr-peers` as neighbors.

## 6. Persistence

None. The package writes nothing to disk. The RIB and the EVPN state are in
memory. After a restart they are rebuilt from the peers, and graceful restart
keeps the peers' forwarding state meanwhile (§8).

## 7. EVPN

`EVPNManager` originates through the speaker. It imports what the speaker's
best-path watch delivers.

| Type | Name | Status |
|---|---|---|
| 1 | Ethernet Auto-Discovery | Not used (single-homed VTEPs); dropped with `ErrUnsupportedRouteType` |
| 2 | MAC/IP Advertisement | Symmetric IRB; originated from the overlay handler's learned MACs (`OverlayModeHandler.LearnMAC`) |
| 3 | Inclusive Multicast Ethernet Tag | Ingress replication; originated per joined VNI (`OverlayModeHandler.AddVNI`) |
| 4 | Ethernet Segment | Not used; dropped |
| 5 | IP Prefix (RFC 9136) | Interface-less. With an L3VNI, `OverlayModeHandler` originates each routed VNI's subnet through `AdvertisePrefix` |

- **RD.** Type-1, `VTEP-IPv4:index`. Each EVI (L2VNI) and IP-VRF (L3VNI) gets
  an index in join order, reused after a leave. A received route with another
  RD type is dropped.
- **RT.** Auto-derived (RFC 8365 §5.1.2.1) by `AutoRouteTarget`
  as `ASN:value`, where
  `value = 1<<28 | DomainID<<24 | VNI`. VNI 10100 in domain 0 under ASN 65000
  is `65000:268445556`. The overlay ASN must fit two octets.
- **Labels.** The VNI travels in the 24-bit label field unshifted
  (RFC 8365 §5.1.3). Every route carries the VXLAN encapsulation community.
- **Import.** A Type-2 route is imported by its MAC-VRF route target. Its
  L3VNI label and Router's MAC are taken only when it also carries the IP-VRF
  route target (RFC 9135 §5.1). Routes the VTEP originated are ignored.
- **MAC mobility** (RFC 7432 §15).
  - A VTEP taking over a MAC uses the holder's sequence number plus one.
  - The highest sequence wins; a tie goes to the lowest VTEP address.
  - A MAC that moves 5 times in 180 s is frozen for 180 s. While frozen,
    received routes are ignored and local advertisement fails with
    `ErrDampeningActive`.
- **RFC 7606.**
  - A path whose NLRI does not parse, is not EVPN, or has a non-Type-1 RD is
    dropped (`ErrRouteDecodingFailed`).
  - A parsed path whose attributes are unusable is treated as a withdrawal
    (`ErrTreatAsWithdraw`). Unusable means any of:
    - attributes that do not parse;
    - no next hop, or no VXLAN community;
    - a Type-2 route for a MAC that is not unicast;
    - conflicting Router's MAC or MAC Mobility communities;
    - a non-unicast Router's MAC;
    - an out-of-range label;
    - an L3VNI label without a Router's MAC;
    - a Type-3 route without an ingress-replication PMSI tunnel;
    - an interface-less Type-5 route without a Router's MAC.
- **Handlers.** `RegisterHandler` subscribers are told changes one at a
  time, in order, under one ordering lock. A route that moves VTEP is reported
  as a withdrawal at the old VTEP followed by the add at the new one. A
  handler must not call `JoinVNI`, `LeaveVNI` or `WithdrawMACIP`. The overlay
  data plane's handler is `handleEVPNRoute`
  (`pkg/sdn/gateway/modes/overlay_evpn.go`), described in
  [the overlay handler](../gateway/engineering.md#the-overlay-handler-overlaymodehandler).
- **Session policy.** An `evpn` peer exchanges only the routes that carry at
  least one route target in its `import-route-targets` /
  `export-route-targets`. An empty list exchanges nothing, with one exception:
  gatewayd fills an overlay rr-peer's empty list with the route target of
  every configured VNI and of the L3VNI (`overlayRRPeers`).

## 8. Failure handling and restart

| Event | Behaviour |
|---|---|
| A session drops | GoBGP retries every `connect-retry` (default 120 s). With graceful restart, the peer keeps the routes for `graceful-restart-time` (default 120 s) |
| A peer exceeds `max-prefixes` / `max-evpn-prefixes` | GoBGP shuts the session down; warning at 80% (§5) |
| BFD detection fails | Counted by `bfd_failure_transitions_total` (§9) |
| A peer is refused at start | gatewayd stops the speaker and the service start fails (§2) |
| The transit service starts twice | `ErrServiceAlreadyActive` (`transitBackend.Start`) |
| The anycast owner cannot start | gatewayd stops the speaker and the service start fails |
| The anycast owner ends by itself | Its prefix is withdrawn and the transit service becomes unhealthy |
| Overlay handler or VNI join fails after the speaker started | The overlay EVPN speaker is stopped (`stopOverlaySpeaker`) |
| Service stop | Transit `Stop` with no speaker returns nil. Overlay `Stop` stops its speaker |
| A learned route is not installed, or the kernel loses it | It is withdrawn from the peers. The producer sends it to the route owner again every 10 seconds (`routeMissingRetry`) |
| The feed of installed routes ends or skips a message | The producer opens it again. What was installed by the earlier feed holds until the new snapshot is complete |
| The route owner goes away | What is advertised stays, and no newly learned route is advertised. The producer tries again after 100 ms, and then at growing intervals of up to 5 seconds. On the new session it sends every learned route again |
| The speaker stops | It stops BGP, and then withdraws its routes from the route owner within 5 seconds (`routeOwnerPatience`) |

**A restarted speaker.** The speaker ends its synchronization with the route
owner as soon as it has sent the routes it has learned. After a start it has
learned none, so the owner removes the routes of the earlier process, and
installs each again when a peer has sent it.

**Supervised mode.** The gateway can run the transit service in a separate
`bgp` process class whose only capability is `CAP_NET_BIND_SERVICE`, and
the overlay service in the `datapath` class (`definitions`,
`pkg/sdn/gateway/process/class.go`). The supervisor restarts a child
that exits:

- with backoff from 500 ms to 30 s;
- within a budget of 5 restarts per 5 minutes, after which
  `ErrRestartBudgetExhausted` is raised (`DefaultRestartBudget`,
  `DefaultRestartWindow`).

The design is in [gateway architecture](../gateway/architecture.md); this
folder does not repeat it.

## 9. Observability

The gateway snapshot (`Gateway.collectBGP`, `pkg/sdn/gateway/snapshot.go`) reports:

- `LocalASN` and `RouterID` from the config;
- for each transit peer, its state, uptime, prefix counts (received, accepted,
  sent), last error and BFD session, and the totals `EstablishedPeers` and
  `ReceivedPrefixes`. `ReceivedPrefixes` adds up the prefixes each peer's import
  policy accepted, not all the prefixes the peers sent.

In supervised mode, the BGP section comes from the bgp child
(`collectSupervisedBGP`). When the child cannot be read, the section keeps the
configured ASN and router ID and records the reason in `BGPState.Error`. The API
does not carry that field (`snapshotBGPToProto`), so a caller sees a section
without peers. **The overlay EVPN speaker is not in the snapshot.**

Prometheus metrics, namespace `gatewayd` (`NewCollector`, `pkg/sdn/gateway/metrics.go`):

| Metric | Labels |
|---|---|
| `gatewayd_bgp_peer_established` | gateway, peer, asn |
| `gatewayd_bgp_peer_uptime_seconds` | gateway, peer |
| `gatewayd_bgp_peer_prefixes` | gateway, peer, direction (`received`, `accepted`, `sent`) |
| `gatewayd_bfd_session_up` | gateway, peer |
| `gatewayd_bfd_failure_transitions_total` | gateway, peer |

## 10. Tests

Run them with `make test-pkg PKG=./pkg/sdn/bgp/`.

| File | Proves |
|---|---|
| `evpn_session_test.go` | Three in-process GoBGP speakers (a reflector and two VTEPs on loopback): Type-2/3/5 exchange, derived RDs and RTs, 24-bit labels, symmetric-IRB labels, MAC mobility A→B→A, 1200 reflected MACs |
| `evpn_codec_test.go` | Wire label bytes; `FuzzDecodeEVPNPath` fuzzes the decoder |
| `policy_session_test.go`, `policy_gobgp_test.go` | The default-reject policy and allowlists against live GoBGP sessions |
| `rtc_dynamic_gobgp_test.go` | Against real GoBGP: RT-constrain filtering of EVPN routes, and dynamic neighbors admitting only the fabric prefix |
| `speaker_test.go`, `peer_test.go`, `peer_extended_test.go` | Speaker lifecycle and peer management |
| `v4_migration_test.go` | Config validation and defaults, `ResolveSecrets`, keychains and policy installed at start, the peer's policy, BFD and prefix limit, and the TCP-AO refusal (`TestSpeaker_TCPAOPeerIsRefusedUntilGoBGPBindsIt`) |
| `rib_producer_test.go` | The producer and the export gate against a fake route owner: a new session, a gap in the feed, a route that is not installed, a planned stop, one reset for a batch, a refused reset; the gate against live GoBGP sessions |
| `attributes_test.go`, `announce_test.go`, `bfd_state_test.go` | Attribute actions, `announce` defaults, BFD state |
| `evpn_test.go`, `evpn_rt_test.go`, `evpn_mobility_test.go` | EVPN manager, route-target derivation, MAC mobility |
| `dampening_test.go`, `rpki_test.go`, `transit_test.go` | Flap dampening, RPKI validation and the transit manager |
| `policy_test.go`, `types_test.go`, `errors_test.go`, `speaker_source_test.go` | Policy sets and route-target patterns, config types and their validation, error values, path source IDs |

`test/integration/sdn/bgp_restart_netns_test.go` runs the speaker with `rib` and
a real kernel in a network namespace: a learned route is advertised only when it
is installed and allowed, a route the kernel loses is withdrawn alone, and a
killed `rib` changes nothing that is advertised. It requires root.

The transport side is proved in `pkg/api/daemon`.
`gateway_bgp_withdraw_rest_sdk_test.go` drives the SDK's REST client against
the webservice gateway router and a `GatewayService` holding a recording
speaker: an IPv4 and an IPv6 withdraw reach the speaker
(`TestGatewayBGPWithdraw_RESTSDKReachesServer`), and a bad prefix is refused
with gRPC's reason (`TestGatewayBGPWithdraw_RESTSDKRefusesBadPrefixLikeGRPC`).
Run it with `make test-pkg PKG=./pkg/api/daemon/ TESTFLAGS='-run BGPWithdraw'`.
