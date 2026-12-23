# DHCP Service

> **Status: REFERENCE** · Last verified: 2026-12-23
> Overview of the DHCPv4 server that gatewayd runs.

`pkg/sdn/dhcp` is a DHCPv4 server built on the CoreDHCP `server4` library. It
leases addresses from the platform IPAM system and can add network-boot
options to its replies.

## Who runs it

**gatewayd serves DHCP.** With `gateway: dhcp:` enabled, `buildDHCP`
(`pkg/sdn/gateway`) starts a `CoreDHCPServer` on the configured interface. The
addresses come from the control plane: platformd holds every allocation and
gatewayd asks it for each one, so two gateways never lease the same address.

**platformd does not serve DHCP.** Its `sdn.dhcp` section only logs the zones
whose policy lists the `dhcp` service and in which the host holds an address.

Both sections are described in [Configuration](configuration.md).

## What it does

| Area | Behaviour |
|------|-----------|
| Protocol | DHCPv4: DISCOVER, REQUEST, RELEASE, DECLINE and INFORM. There is no DHCPv6 server |
| Interfaces | One UDP 67 socket per interface, each with its own pool and options |
| Addresses | Allocated, renewed and released through an `ipam.Allocator` |
| Leases | In memory, looked up by IP or MAC (`LeaseStore`) |
| Network boot | Next-server and boot file by client architecture, and an iPXE script for a client that already runs iPXE |
| Statistics | Message and lease counters (`ServerStats`) |

## Message flow

```
Client                          Server
   │                              │
   │──────── DHCPDISCOVER ───────►│
   │                              │ allocate an address from IPAM
   │◄─────── DHCPOFFER ───────────│
   │                              │
   │──────── DHCPREQUEST ────────►│
   │                              │ renew the allocation in IPAM
   │◄─────── DHCPACK ─────────────│
   │                              │
   │──────── DHCPREQUEST ────────►│ (renewal, from T1)
   │◄─────── DHCPACK ─────────────│
   │                              │
   │──────── DHCPRELEASE ────────►│ (optional)
   │                              │ release the address to IPAM
```

A REQUEST that IPAM does not confirm gets a DHCPNAK, and the client starts
again with a DISCOVER.

## Package structure

```
pkg/sdn/dhcp/
├── types.go            # ServerConfig, InterfaceConfig, DHCPOptions, PXEOptions, Lease
├── errors.go           # Error values and types
├── server.go           # Server interface and statistics
├── coredhcp.go         # CoreDHCPServer: one server4 socket per interface
├── lease_manager.go    # LeaseStore
├── plugin_ipam.go      # IPAMPlugin: message handlers and address allocation
├── plugin_pxe.go       # PXEPlugin: network-boot options
└── zone_pool.go        # ResolvePoolForZone
```

## Inspecting pools and leases

There is no `platformctl sdn dhcp` command group and no DHCP endpoint. Because
the control plane holds the allocations behind the leases, the IPAM commands
show them:

```bash
platformctl sdn ipam pool list
platformctl sdn ipam allocations
```

More in [CLI Usage](cli-usage.md).

## Documentation

| Document | Description |
|----------|-------------|
| [Architecture](architecture.md) | Components, message handling, network boot, Go interface |
| [Configuration](configuration.md) | The gatewayd and platformd sections, and the Go types |
| [Plugins](plugins.md) | The IPAM and PXE plugins and their options |
| [API Reference](api-reference.md) | The Go `Server` interface |
| [CLI Usage](cli-usage.md) | Reading pools and allocations, releasing an address |

## References

- [RFC 2131 - DHCP](https://datatracker.ietf.org/doc/html/rfc2131)
- [RFC 2132 - DHCP Options](https://datatracker.ietf.org/doc/html/rfc2132)
- [RFC 4578 - DHCP PXE Options](https://datatracker.ietf.org/doc/html/rfc4578)
- [CoreDHCP Project](https://github.com/coredhcp/coredhcp)
