# Tunnel Management

> **Status: REFERENCE** · Last verified: 2026-12-27
> The gateway's transit-relay tunnels in `pkg/sdn/tunnel`.

The `pkg/sdn/tunnel` package manages the gateway's point-to-point tunnels to
the transit relays (the remote nodes that hold the site's eBGP) through
Linux netlink, under a **pluggable transport**, and pins each tunnel's outer
packets to the WAN uplink it was sourced from.

## Architecture

Two managers, both idempotent and safe for concurrent use:

- `tunnel.Manager` — creates, re-keys and removes tunnels from `TunnelConfig`.
- `tunnel.UplinkManager` — owns a routing table per WAN uplink and the `ip rule`s
  that steer traffic into it.

The `Manager` is built with options: `WithKeyProvider` (required by the `ipsec`
and `wireguard` transports; gatewayd resolves references through its `secret-store:`),
`WithUplinks` (required when a tunnel names an uplink) and `WithIPsecInventory`
(the file that records the installed ESP pairs, see below). A configuration whose
prerequisites are missing is refused before any netlink call
(`ErrKeyProviderRequired`, `ErrUplinkUnknown`).

## Transports

| `transport` | Carrier | Protection | Builds |
|---|---|---|---|
| `gre` (default) | `gre` / `gre6` / `ipip` link | none | all |
| `ipsec` | the same carrier | ESP, transport mode, `rfc4106(gcm(aes))` 256-bit with 128-bit ICV, ESN, anti-replay window — programmed as XFRM states and policies selecting only the carrier protocol between the two endpoints | all |
| `wireguard` | its own kernel interface | WireGuard (Curve25519 / ChaCha20-Poly1305 / BLAKE2s) | `!fips` only — refused with `ErrTransportUnavailable` under the `fips` build tag |

Keys never appear in configuration: `ipsec.key-ref`, `ipsec.peer-key-ref` and
`wireguard.key-ref` are references the `KeyProvider` resolves. Material is checked for
the exact length the transport needs (36 bytes for AES-256-GCM key+salt, 32 for a
WireGuard private key), handed to the kernel, and zeroized. An empty or short key
is a typed error (`ErrKeyMaterial`) that names the reference and never the bytes.

Install order is fail-closed: for `ipsec` the SAs are programmed first, then the
policies, and only then is the carrier interface created, so no carrier packet
ever leaves in the clear; a failure at any step unwinds what preceded it.
Removal is the reverse. `Rekey(name)` re-resolves both references and updates the
SAs in place (`XFRM_MSG_UPDSA`), outbound first; SPIs and policies do not change,
so the peer rotates the same references in lockstep and traffic never stops.
Nothing in the platform calls `Rekey`: `ipsec.rekey-interval` is reported in the
tunnel status but drives no timer. Liveness is not this package's job: BFD on the
BGP neighbor detects a dead path. GRE keepalives are not implemented.

A link `EnsureTunnel` finds in the kernel without tracking it, as a killed
datapath leaves one, is adopted instead of recreated when it is exactly the
configured tunnel (`Manager.adoptable`). A `gre` link must match its kind,
endpoints, key, TTL, MTU, up state and exact tunnel addresses. A `wireguard`
device must match MTU, up state and addresses as well, and its private key and
listen port, read back from the kernel, must equal the configuration (any port
when `listen-port` is unset). Its peers are then reconciled by diff: a peer the
tunnel does not configure is removed, and the configured peer is set in place
only when its endpoint, keepalive, allowed IPs or preshared key differ, so its
session survives. An `ipsec` carrier is adopted on the `gre` test, and its SAs
and policies are then reconciled against the kernel's (`reconcileIPsec`, which a
fresh install runs too): each is read back by SPI or selector; a matching SA or
policy is kept, so the live SAs keep their sequence numbers and replay state; a
differing SA (endpoints, mode, request id, ESN, replay window, algorithm or key,
the key compared in constant time) is deleted and re-added; a differing policy
(action, mark, or template endpoints, mode, request id or `optional` flag, since
an optional template would let unencrypted carrier traffic in) is replaced in place (`XFRM_MSG_UPDPOLICY`); a missing one is added. The kernel
hands SA keys back to `CAP_NET_ADMIN`, except in lockdown confidentiality mode,
where they come back zeroed and the SAs are therefore always replaced. An SA or
policy at the same key that is not of the shape the manager builds belongs to
another installer: it is never replaced, and the tunnel is refused
(`ErrIPsecForeignSA`, `ErrIPsecForeignPolicy`). An adoption that fails part-way
removes nothing, so the next attempt finds the live SAs still in place, except
that a foreign policy takes the carrier down, because its protection cannot be
proven; a fresh install that fails unwinds as above. A link that differs in a
single field is deleted and recreated.

The manager records every ESP pair it installs, with its policies and carrier,
in `ipsec-installed.json` under gatewayd's `--data-dir`. Once every configured
tunnel is ensured, `SweepIPsec` removes the recorded carriers, policies and SAs
that no configured tunnel names; gatewayd also runs it when it starts with no
tunnel configured. State the record does not hold is never touched, and without
a data directory nothing is recorded or swept.

## Uplinks and policy routing

An `UplinkConfig` names a WAN interface, a routing table id (100–252), the ISP's
IPv4/IPv6 next hops and the uplink's own addresses. `EnsureUplink` installs a
default route in that table and a source rule per address. `BindTunnel` adds a
higher-priority rule for the tunnel's outer endpoint pair
(`from <local>/32 to <remote>/32 lookup <table>`, `/128` for IPv6 endpoints), so a tunnel sourced on uplink A
never egresses through uplink B when the main table's default moves — the
platform's equivalent of an upstream router's `tunnel route-via … mandatory` plus its
return-path PBR. Rules already present in the kernel are adopted, not
duplicated; removal takes the tunnel's pin, then the source rules, then the
table routes.

## Usage

```go
uplinks := tunnel.NewUplinkManager(logger)
_ = uplinks.EnsureUplink(ctx, tunnel.UplinkConfig{
    Name: "ispa", Interface: "eth6", Table: 101,
    GatewayV4: "198.51.100.6", Addresses: []string{"198.51.100.4/29"},
})

mgr := tunnel.NewManager(logger, tunnel.WithKeyProvider(kms), tunnel.WithUplinks(uplinks))
defer mgr.Close()

err := mgr.EnsureTunnel(ctx, tunnel.TunnelConfig{
    Name: "gre-relay-ispa", Type: "gre", Transport: "ipsec", Uplink: "ispa",
    Local: "198.51.100.4", Remote: "203.0.113.100", TunnelIP: "10.4.128.2/31",
    IPsec: &tunnel.IPsecConfig{KeyRef: "kms://platform/tunnel/relay-ispa/out", SPIOut: 0x1001, SPIIn: 0x1002},
})
```

## Integration with BGP

The tunnel addresses (`/31`s from the environment's tunnel point-to-point range,
`10.4.128.0/22` in environment 4 of the
[reference network](../../architecture/reference-network.md)) are the iBGP peer addresses in
`BGPConfig.Neighbors`. The gateway's tunnels service builds both managers from
the `tunnels:` and `routing-uplinks:` sections of the gateway configuration
(`buildTunnels` in `pkg/sdn/gateway/handlers.go`). `routing-uplinks:` is distinct from the
gateway's `uplinks:`, which are the NAT and NIC ports.

See [configuration.md](configuration.md) for the field reference.
