# DHCP API Reference

> **Status: REFERENCE** · Last verified: 2026-12-23
> How the DHCP server is driven: configuration, not an API.

## Overview

gatewayd runs the DHCP server (`pkg/sdn/dhcp`) for its `dhcp:` section (see
[Configuration](configuration.md)). There is no wire API for DHCP: no REST,
gRPC, QUIC or MCP service and no `platformctl sdn dhcp` commands.

The control plane's IPAM system holds the allocations behind the leases:

- CLI: `platformctl sdn ipam pool list`, `platformctl sdn ipam allocations`
- API: see [IPAM API Reference](../ipam/api-reference.md)

## Go Service Interface

Embedders interact with the DHCP service through the `Server` interface
in `pkg/sdn/dhcp`:

```go
type Server interface {
    // Start starts the DHCP server on all configured interfaces.
    Start(ctx context.Context) error

    // Stop stops the DHCP server gracefully.
    Stop(ctx context.Context) error

    // Running returns true if the server is currently running.
    Running() bool

    // GetLease retrieves a lease by MAC address.
    GetLease(mac net.HardwareAddr) (*Lease, bool)

    // GetLeaseByIP retrieves a lease by IP address.
    GetLeaseByIP(ip netip.Addr) (*Lease, bool)

    // ListLeases returns the leases that have not expired.
    ListLeases() []*Lease

    // ReleaseLease releases a lease by MAC address.
    // Returns ErrLeaseNotFound if no lease exists for the MAC.
    ReleaseLease(mac net.HardwareAddr) error

    // Stats returns current server statistics.
    Stats() ServerStats
}
```

See `pkg/sdn/dhcp/types.go` for the `Lease`, `ServerStats`, and
configuration types, and [Configuration](configuration.md) for the YAML
reference.

## See Also

- [README](README.md) — Service overview and architecture
- [Configuration](configuration.md) — YAML configuration reference
- [Plugins](plugins.md) — IPAM and PXE plugin documentation
- [IPAM API Reference](../ipam/api-reference.md) — Pool/allocation APIs
