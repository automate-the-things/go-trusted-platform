# DHCP CLI Usage

> **Status: REFERENCE** · Last verified: 2026-12-27
> Reading DHCP pools and allocations with `platformctl sdn ipam`.

There is no `platformctl sdn dhcp` command group. gatewayd serves DHCP from
the control plane's IPAM system (see [Configuration](configuration.md)), so the
IPAM commands show the pools and the allocations behind the leases.

```bash
# Pools
platformctl sdn ipam pool list
platformctl sdn ipam pool get --id <pool-id>

# Current allocations (all pools, or one pool)
platformctl sdn ipam allocations
platformctl sdn ipam allocations --pool-id <pool-id>
```

The list holds every allocation, not only those made for DHCP clients.

## Release an address

```bash
platformctl sdn ipam release --ip 198.18.0.50
```

A client that still uses the address gets a DHCPNAK at its next renewal and
starts again with a DISCOVER.

## See Also

- [Who runs the DHCP server](architecture.md#who-runs-the-dhcp-server) — Service overview
- [Configuration](configuration.md) — The `dhcp:` sections
- [SDN CLI Usage](../cli-usage.md) — Full SDN CLI reference
