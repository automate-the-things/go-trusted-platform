# Tunnel Configuration Reference

> **Status: REFERENCE** · Last verified: 2026-12-27
> The tunnel configuration fields.

gatewayd reads every section on this page from under its `gateway:` key:
`gateway.tunnels`, `gateway.routing-uplinks` and `gateway.bgp`.

## TunnelConfig

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | - | Interface name (max 15 chars) |
| `type` | string | yes; not with `wireguard` | - | Carrier: `gre`, `gre6`, or `ipip`. With `transport: wireguard` the key is refused: the tunnel has no carrier |
| `transport` | string | no | `gre` | `gre`, `ipsec`, or `wireguard` (`wireguard` is refused in FIPS builds) |
| `uplink` | string | no | - | Name of the `UplinkConfig` whose table carries the outer packets |
| `local` | string | yes | - | Local endpoint IP address |
| `remote` | string | yes | - | Remote endpoint IP address |
| `tunnel-ip` | string | yes | - | Tunnel interface IP in CIDR (e.g., `10.4.128.2/31`) |
| `tunnel-ipv6` | string | no | - | Optional IPv6 address in CIDR |
| `mtu` | int | no | 1400 | Tunnel interface MTU (68-65535) |
| `ttl` | int | no | 64 | IP TTL for tunnel packets (1-255). The `wireguard` transport does not use it |
| `key` | uint32 | no | 0 (no key) | GRE key for traffic isolation. Only a `type: gre` carrier uses it |
| `ipsec` | section | when `transport: ipsec` | - | see below |
| `wireguard` | section | when `transport: wireguard` | - | see below |

A `gre` transport with an `ipsec` or `wireguard` section, or a section that does
not match the transport, is a validation error.

### `ipsec`

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `key-ref` | string | yes | - | Key-store reference for the outbound SA (36 bytes: AES-256 key + 4-byte salt). Under gatewayd this is a `kms://` reference resolved through the `secret-store:` section — see [the gateway user guide](../../gateway/user.md#keys-and-passwords-where-they-come-from) |
| `peer-key-ref` | string | no | `key-ref` | Reference for the inbound SA |
| `spi-out` | uint32 | yes | - | Outbound SPI, non-zero |
| `spi-in` | uint32 | yes | - | Inbound SPI, non-zero, different from `spi-out` |
| `replay-window` | int | no | 128 | Anti-replay window in packets |
| `rekey-interval` | duration | no | 8h | Reported in the tunnel status; nothing calls `Rekey` on it |

### `wireguard` (non-FIPS builds only)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `key-ref` | string | yes | - | Key-store reference for this node's 32-byte private key |
| `peer-public-key` | string | yes | - | Peer's public key, base64 |
| `remote-port` | int | yes | - | Peer's UDP port |
| `listen-port` | int | no | kernel-chosen | Local UDP port |
| `persistent-keepalive` | duration | no | 25s | Persistent keepalive |

The peer's allowed IPs are the networks of `tunnel-ip` and `tunnel-ipv6`, and
no key changes them. The tunnel carries traffic between those addresses only,
not traffic routed to a prefix behind the peer.

## UplinkConfig

The gateway reads these from its `routing-uplinks:` section; the gateway's
`uplinks:` section is the NAT and NIC ports, a different type.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | - | Referenced by `TunnelConfig.uplink` |
| `interface` | string | yes | - | WAN interface |
| `table` | int | yes | - | Routing table id, 100–252, unique per uplink |
| `gateway-v4` | string | one of | - | ISP IPv4 next hop |
| `gateway-v6` | string | one of | - | ISP IPv6 next hop |
| `addresses` | []string | yes | - | The uplink's own addresses (CIDR); traffic sourced from them uses the table |
| `priority` | int | no | 1000 | `ip rule` priority for the source rules; tunnel pins use `priority - 100` |

## Example: two uplinks, an ESP-protected tunnel per uplink

Tunnel inner addresses are `/31`s from the environment's tunnel point-to-point
range (`10.4.128.0/22` in environment 4 of the
[reference network](../../architecture/reference-network.md)), never its first
`/31` (`10.4.128.0/31` is the reserved gateway HA sync link).

```yaml
gateway:
  routing-uplinks:
    - name: ispa
      interface: eth6
      table: 101
      gateway-v4: 198.51.100.6
      addresses: ["198.51.100.4/29"]
    - name: ispb
      interface: eth7
      table: 102
      gateway-v4: 192.0.2.6
      addresses: ["192.0.2.4/29"]

  tunnels:
    - name: gre-relay-ispa
      type: gre
      transport: ipsec
      uplink: ispa
      local: "198.51.100.4"
      remote: "203.0.113.100"
      tunnel-ip: "10.4.128.2/31"
      ipsec:
        key-ref: kms://platform/tunnel/relay-ispa/out?enc=base64
        peer-key-ref: kms://platform/tunnel/relay-ispa/in?enc=base64
        spi-out: 0x1001
        spi-in: 0x1002
    - name: gre-relay-ispb
      type: gre
      transport: gre            # plain GRE, no protection
      uplink: ispb
      local: "192.0.2.4"
      remote: "203.0.113.100"
      tunnel-ip: "10.4.128.4/31"
```

## Example: iBGP via plain GRE to a relay

One entry per (relay × uplink), so a single ISP failing leaves a tunnel
standing. With a second relay, add its two entries the same way.

```yaml
gateway:
  tunnels:
    - name: gre-relay-ispa
      type: gre
      local: "198.51.100.4"
      remote: "203.0.113.100"
      tunnel-ip: "10.4.128.2/31"
      mtu: 1400
      ttl: 64

    - name: gre-relay-ispb
      type: gre
      local: "192.0.2.4"
      remote: "203.0.113.100"
      tunnel-ip: "10.4.128.4/31"
      mtu: 1400
      ttl: 64
```

## BGP AnnounceConfig

`BGPConfig.Announce` (`AnnounceConfig`) lists the prefixes the speaker may
announce to a peer that has no `export-allow` of its own. It is an allowlist:
the speaker does not originate these prefixes. A route for one of them must
reach the speaker from another source before a peer sees it. The neighbors are
`BGPConfig.Neighbors`, under the `peers:` key; the [BGP user
guide](../../bgp/user.md) covers the other `bgp:` keys.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `ipv4` | []string | no | - | IPv4 prefixes (CIDR) that may be announced, matched exactly |
| `ipv6` | []string | no | - | IPv6 prefixes (CIDR) that may be announced, matched exactly |

```yaml
gateway:
  bgp:
    router-id: "10.4.6.2"
    asn: 64512
    announce:
      ipv4:
        - "203.0.113.0/24"
      ipv6:
        - "2001:db8::/36"
    peers:
      - address: "10.4.128.3"
        asn: 64512
        description: "upstream relay over ISP A"
        ipv4-unicast: true
        ipv6-unicast: true
      - address: "10.4.128.5"
        asn: 64512
        description: "upstream relay over ISP B"
        ipv4-unicast: true
        ipv6-unicast: true
```
