# BGP Speaker — User Guide

> **Status: NORMATIVE** · Scope: `pkg/sdn/bgp/` and the gatewayd services that run it · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

BGP runs only on a gateway, in `gatewayd`. You configure it in the gateway's
config file, under `gateway:`. The worked example is the x10 profile's
`configs/platform/templates/dedicated/supermicro/x10/gatewayd.yaml` (its
`bgp:` and `overlay:` sections). Every key is listed in
[engineering.md §5](engineering.md#5-configuration).

## 1. Peer with an upstream router

Add a `bgp:` section. That alone turns the transit service on.

```yaml
gateway:
  bgp:
    router-id: 203.0.113.4
    asn: 64500
    peers:
      - name: upstream-a
        address: 198.51.100.1
        asn: 64496
        auth-type: md5
        auth-key-ref: kms://platform/bgp/upstream-a
        families: [ipv4-unicast, ipv6-unicast]
        max-prefixes: 10
        policy:
          import-allow:
            - prefix: 0.0.0.0/0
            - prefix: "::/0"
```

- **Both directions reject by default.** A peer with no `policy` exchanges
  nothing. Use `import-allow` and `export-allow` to list what may pass, or set
  `import-default-accept` / `export-default-accept` to accept everything.
- **A listed prefix matches exactly.** `0.0.0.0/0` admits the default route
  only. Add `max-length` to also admit longer prefixes: `198.51.100.0/24` with
  `max-length: 26` admits that /24 and every /25 and /26 inside it.
- **Secrets are references.** `auth-key-ref` names a secret, which is
  resolved when the service starts. The key itself never goes in the file.
- **MD5 is refused in FIPS builds** (`ErrAuthTypeUnavailableInFIPS`). Use
  `auth-type: none` there.
- **Do not use `auth-type: tcp-ao`.** The config validates, but the peer is
  refused when the service starts, with `ErrTCPAOSessionBindingUnsupported`.
  A refused peer stops the speaker, so the whole transit service then fails to
  start.

## 2. Detect a dead link faster

Add BFD to the peer:

```yaml
        bfd:
          enabled: true
          desired-min-tx-interval: 300ms
          required-min-rx-interval: 300ms
          detection-multiplier: 3
```

Intervals below 50 ms are refused (`ErrBFDIntervalTooShort`). BFD uses UDP
port 3784 unless `port` is set.

## 3. Prefer one upstream over another

Set an import attribute on the preferred peer:

```yaml
        policy:
          import:
            local-pref: 200
```

`med`, `prepend`, `communities` and `large-communities` are set the same way.
Which attributes are valid in which direction is checked at load.

## 4. Announce a prefix

A gateway originates one prefix: the one in its `anycast:` section, beside
`bgp:`. It announces the prefix while its attestation verdict, announce permit
and health checks pass. The section, its keys and when the prefix is withdrawn
are in
[Originating an anycast prefix](../gateway/user.md#originating-an-anycast-prefix-anycast).

- A peer must also be allowed to receive the prefix: list it in that peer's
  `export-allow`.
- `announce:` does not announce anything. It is the default export allowlist
  for any peer without an `export-allow`. An `announce:` prefix that overlaps
  the anycast prefix is refused (`ErrAnycastConfigInvalid`).
- A route the gateway learned from a peer is passed on to a peer whose allowlist
  admits it, and only while the kernel holds the route ([§9](#9-learned-routes)).
- `platformctl sdn gateway bgp announce` answers "not configured", because
  `platformd` holds no speaker ([api.md §2](api.md#2-behaviour-on-main)).

## 5. Join the overlay's EVPN control plane

List your route reflectors under the overlay section's `rr-peers`:

```yaml
gateway:
  overlay:
    enabled: true
    overlay-asn: 65000
    rr-peers:
      - name: rr-1
        address: 198.51.100.10
        asn: 65000
        families: [evpn]
```

- **`overlay-asn` must be 64512–65534.**
- **No `passive` reflectors.** The overlay speaker only dials out, so a
  passive rr-peer is refused.
- **Route targets.** They are `ASN:(1<<28 | VNI)` for domain 0. VNI 10100
  under ASN 65000 is `65000:268445556`
  ([engineering.md §7](engineering.md#7-evpn)). An rr-peer without
  `import-route-targets` or `export-route-targets` gets, in that direction,
  the route target of every configured VNI and of the L3VNI. A list you write
  is kept as it is.
- **The reflectors are yours.** The platform does not run a route reflector
  ([architecture.md §2](architecture.md#2-who-runs-a-speaker)).

## 6. Check that sessions are up

```bash
platformctl sdn gateway snapshot --gateway-id gw-east-1
```

The BGP section shows the local ASN, the router ID, and each transit peer's
state, its received, accepted and sent prefix counts, and its BFD session. A
peer with `recv` above zero and `accepted=0` is up, but its import policy admits
nothing. The overlay EVPN sessions are not shown.

The same data is exported as Prometheus metrics:

- `gatewayd_bgp_peer_established`;
- `gatewayd_bgp_peer_uptime_seconds`;
- `gatewayd_bgp_peer_prefixes`;
- `gatewayd_bfd_session_up`;
- `gatewayd_bfd_failure_transitions_total`.

See [engineering.md §9](engineering.md#9-observability).

## 7. When it does not start

| Error | Cause | Fix |
|---|---|---|
| `ErrServiceUnavailable` "the transit service needs a bgp: section" | `transit.enabled` without `bgp:` | Add `bgp:` |
| `ErrInvalidRouterID` / `ErrInvalidASN` | Bad `router-id` or `asn` | Fix the value |
| `ErrAuthSecretRequired` | `md5` without `auth-key-ref`, or `tcp-ao` without `keychain` | Add the reference |
| `ErrSecretResolutionFailed` / `ErrSecretEmpty` | The referenced secret is missing or empty | Store the secret |
| `ErrKeychainNotFound` | A `tcp-ao` peer names an unknown keychain | Fix `keychain` |
| `ErrTCPAOSessionBindingUnsupported` | Any `tcp-ao` peer | Use `md5` or `none` (§1) |
| `ErrOverlayConfigInvalid` | `overlay-asn` outside 64512–65534, or a `passive` rr-peer | Fix the ASN, or remove `passive` |
| `ErrInvalidHoldTime` | `hold-time` 1 or 2 | Use at least 3, or 0 for the default of 90 seconds |
| `ErrAnycastConfigInvalid` | A wrong `anycast:` section, or an `announce:` prefix that overlaps it | Fix the section |

A session that reaches its `max-prefixes` (or `max-evpn-prefixes`) is shut
down; a warning is logged at 80%
([engineering.md §8](engineering.md#8-failure-handling-and-restart)).

## 8. Restart behaviour

- A dropped session is retried every `connect-retry` seconds (default 120).
  Write the session timers as plain numbers of seconds: `connect-retry: 30`.
- Graceful restart is on by default (120 s). Turn it off with
  `graceful-restart: false`.
- When the gateway runs its services as supervised processes, a crashed
  bgp process is restarted with backoff, at most 5 times in 5 minutes. See
  [gateway architecture](../gateway/architecture.md).
- A speaker that starts has no learned routes yet. The routes of the earlier
  process leave the kernel, and each comes back when a peer has sent it again.
- When the `rib` process restarts, the speaker keeps advertising what it
  advertised, and sends `rib` its routes again. A newly learned route is not
  advertised until `rib` is back.

## 9. Learned routes

The transit speaker puts the unicast routes it accepts from its peers into the
kernel's main table, through the gateway's `rib` service. They carry protocol
241, and metric 20 for an external peer or 200 for a peer with the gateway's own
ASN:

```bash
ip route show proto 241
```

- A learned route is advertised to other peers only while the kernel holds it,
  and only to a peer whose `export-allow` admits it. It follows a change in the
  kernel after about one second.
- A route the kernel refuses, or that is deleted by hand, is withdrawn from the
  peers. The speaker offers it to the kernel again every 10 seconds, so a route
  whose next hop becomes reachable needs no action.
- A route of another program with the same prefix and metric is left alone, and
  the learned route is then not installed.
- A normal stop of the transit service removes its routes from the kernel.
