# DHCP Configuration Reference

> **Status: REFERENCE** · Last verified: 2026-12-27
> The gatewayd `dhcp:` and `pxe:` sections, platformd's `sdn.dhcp`, and the Go types.

Two daemon sections name DHCP. gatewayd's `dhcp:` runs the server; platformd's
`sdn.dhcp` only reports zones.

## gatewayd: `dhcp:`

The section sits under `gateway:` in gatewayd's configuration
(`DHCPServiceConfig` in `pkg/sdn/gateway`).

```yaml
gateway:
  dhcp:
    enabled: true
    interface: "eth0"
    zone: "provisioning"          # the zone whose IPAM pool to lease from
    # pool-start: "198.18.0.50"   # or: the pool with exactly this range
    # pool-end: "198.18.0.254"
    lease-duration: 24h
```

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| enabled | bool | `false` | Serve DHCP |
| interface | string | — (required) | Interface to serve |
| zone | string | empty | Zone whose IPAM pool supplies the addresses |
| pool-start / pool-end | string | empty | Select the pool whose dynamic range is exactly this one; both or neither |
| lease-duration | duration | 24 hours | Lease time; `0` is the default |

A section with neither `zone` nor a full range, or with half a range, is
refused with `ErrConfigurationInvalid`.

**Choosing the pool.** `pool-start` and `pool-end` do not create a range: they
pick an existing pool, within `zone` when that is set, and
`ErrDHCPPoolRange` is returned unless exactly one pool has that range. With
`zone` alone, the zone must have exactly one pool: none is
`ErrNoPoolForZone`, more than one is `ErrAmbiguousZonePool`. The pool is
resolved each time the server starts.

**The interface.** The pool must be IPv4, and the interface's first IPv4
address must lie inside the pool's CIDR (`ErrDHCPServerAddress` otherwise).
That address is the server identifier in the replies.

**What a client receives.** The subnet mask of the pool's CIDR, the pool's
gateway as router, the lease time, T1 at 50% and T2 at 87.5% of it. This
section has no DNS, domain or NTP keys, and those options are not sent.

The addresses come from platformd over gatewayd's control-plane connection.
Without that allocator the section fails to start (`ErrRuntimeMissing`).

## gatewayd: `pxe:`

`pxe:` serves the boot files (`PXEServiceConfig`). When `dhcp:` serves the
same interface, its offers and acknowledgements point network-boot clients at
this server.

```yaml
gateway:
  pxe:
    enabled: true
    interface: "eth0"
    http-port: 8069
    tftp-port: 69
    kernel-path: /var/lib/gatewayd/boot/vmlinuz
    initrd-path: /var/lib/gatewayd/boot/initramfs
```

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| enabled | bool | `false` | Serve boot files |
| interface | string | — (required) | Interface whose IPv4 address the HTTP and TFTP servers bind |
| firmware-dir | string | the iPXE cache directory | Directory of iPXE firmware. Nothing is downloaded |
| http-port | int | — (required) | HTTP port, 1-65535 |
| tftp-port | int | 69 | TFTP port; `0` is the default |
| kernel-path / initrd-path | string | — (required) | Boot files, both in the same directory |
| config-server-url | string | empty | Passed to the kernel as `platform_config=` |
| bootstrap-strategy | string | empty | Passed to the kernel as `bootstrap_strategy=` |

The HTTP server publishes the directory of the kernel under `/files/` and the
boot script at `/boot.ipxe`.

## platformd: `sdn.dhcp`

```yaml
sdn:
  enabled: true
  dhcp:
    enabled: true
    interface: "eth0"
```

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| enabled | bool | `false` | Log the zones this host is placed to serve |
| interface | string | empty | Named in the log line; nothing is bound |

A zone is logged when its policy lists the `dhcp` service and the host holds
an address in it. Without one, platformd logs a warning. No DHCP is served
either way.

## Pools

Each zone's pool is derived from `sdn.environment`; its dynamic range starts
at host number 50. Further pools come from `sdn.ipam.pools`. See
[IPAM Configuration](../ipam/configuration.md).

## Go configuration types

Code that embeds `pkg/sdn/dhcp` fills in these types:

```go
type ServerConfig struct {
    Interfaces           []InterfaceConfig
    DefaultLeaseDuration time.Duration
    IPAMBackend          string            // "", "memory" or "quicbaas"
    IPAMConfig           map[string]string
}

type InterfaceConfig struct {
    Name    string      // eth0, br0, ...
    Network string      // "", "public" or "private"
    Address netip.Addr  // server identifier in the replies
    PoolID  string      // IPAM pool ID
    Options DHCPOptions
    PXE     *PXEOptions // nil: no network-boot options
}

type DHCPOptions struct {
    SubnetMask   net.IPMask
    Router       netip.Addr
    DNS          []netip.Addr
    DomainName   string
    LeaseTime    time.Duration // 0: 24 hours
    RenewalTime  time.Duration // T1; 0: half of LeaseTime
    RebindTime   time.Duration // T2; 0: 7/8 of LeaseTime
    NTPServers   []netip.Addr
    MTU          uint16
    Hostname     string
    NextServer   net.IP
    BootFileName string
}

type PXEOptions struct {
    NextServer          net.IP            // required
    BootFileName        string            // required; the default boot file
    TFTPRoot            string
    ArchitectureFilters map[uint16]string // client architecture -> boot file
    IPXEScript          string            // boot file for a client running iPXE
}
```

`NewCoreDHCPServer` checks the configuration: at least one interface, each
with a name, a valid address and a pool ID. The allocator passed to it is the
one used; `IPAMBackend` is only checked against the names above
(`ErrIPAMBackendInvalid`). The lease time is each interface's
`Options.LeaseTime`; `DefaultLeaseDuration` is not read. Network-boot options
come from `PXE`, not from `Options.NextServer` and `Options.BootFileName`.

```go
allocator := backends.NewMemoryBackend() // pkg/sdn/ipam/backends

server, err := dhcp.NewCoreDHCPServer(&dhcp.ServerConfig{
    Interfaces: []dhcp.InterfaceConfig{{
        Name:    "eth0",
        Network: dhcp.NetworkPrivate,
        Address: netip.MustParseAddr("192.0.2.1"),
        PoolID:  "internal-pool", // a pool that exists in the allocator
        Options: dhcp.DHCPOptions{
            SubnetMask: net.CIDRMask(24, 32),
            Router:     netip.MustParseAddr("192.0.2.1"),
            DNS:        []netip.Addr{netip.MustParseAddr("192.0.2.53")},
            LeaseTime:  24 * time.Hour,
        },
    }},
    IPAMBackend: dhcp.IPAMBackendMemory,
}, allocator)
if err != nil {
    return err
}
if err := server.Start(ctx); err != nil {
    return err
}
defer server.Stop(ctx)
```

## See Also

- [Who runs the DHCP server](architecture.md#who-runs-the-dhcp-server) — Service overview
- [Architecture](architecture.md) — Component design
- [IPAM Configuration](../ipam/configuration.md) — Pool definitions
- [Gateway user guide](../../gateway/user.md) — The other `gateway:` sections
