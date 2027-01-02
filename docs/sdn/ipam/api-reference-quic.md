# IPAM QUIC API Reference

> **Status: REFERENCE** · Last verified: 2026-12-23
> IPAM on the gateway QUIC opcodes.

IPAM operations ride the gateway QUIC surface: category opcode `0x2F`
(`OpGatewayCategory`) with the IPAM sub-opcodes, served on UDP port 9444
(mTLS). Category `0x3F` (`OpIPAMCategory`) takes the same eight sub-opcodes and
no other gateway operation. Payloads are msgpack-encoded structs from
`sdk/go/wire/quicwire/gateway_ipam.go`, handled in
`pkg/api/quic/gateway_handlers.go`.

## IPAM Sub-opcodes

The constants are in `sdk/go/wire/quicwire/gateway_opcodes.go`.

| Sub-opcode | Constant |
|-----------|-----------|
| `0x08` | `OpGatewayListIPAMPools` |
| `0x09` | `OpGatewayAllocateIP` |
| `0x0A` | `OpGatewayReleaseIP` |
| `0x0B` | `OpGatewayListAllocations` |
| `0x0C` | `OpGatewayCreateIPAMPool` |
| `0x0D` | `OpGatewayDeleteIPAMPool` |
| `0x0E` | `OpGatewayGetIPAMPool` |
| `0x0F` | `OpGatewayUpdateIPAMPool` |

A list request carries `limit` (default 100, at most 1000) and no offset: the
response holds the first `limit` entries.

Pool payloads (`IPAMPoolInfo`) and the create request carry the allocation
window as `reserved`, `range_start` and `range_end`. The update request
replaces the window only when `update_window` is true, with exactly the
values given. A reserved requested address or a window that does not fit
the CIDR answers `StatusInvalidArgument` (`ErrGatewayIPAMWindow`). QUIC is
the only transport whose allocate takes a requested address.

An update keeps the pool's lease time when `lease_duration_nanos` is 0, unless
`update_lease_duration` is true: then a 0 is stored and the leases of the pool
never expire. A negative lease time keeps the value. An
`inactivity_timeout_nanos` of 0 always keeps the value.

Pools carry no DNS servers on any transport.

### Allocate and release

Allocation and release go through the daemon's IPAM allocator, the same one
gRPC and REST use.

`GatewayAllocateIPRequest` (`0x09`):

| Field | Required | Meaning |
|---|---|---|
| `pool_id` | yes | Pool to allocate from |
| `owner` | yes | The device the address is allocated to. gRPC and REST call it `device_id` and also require it. A missing owner gets `StatusInvalidArgument`. |
| `ip_address` | no | Allocate this specific address. If another allocation holds it, the answer is `StatusAlreadyExists`. |
| `type` | no | `dynamic` (default) or `static`. `static` requires `ip_address`. Any other value gets `StatusInvalidArgument`. |
| `hostname` | no | Recorded with the allocation |
| `ttl` | no | Lease in seconds; overrides the pool default |
| `labels` | no | Recorded as allocation metadata |
| `mac_address` | — | IPAM records no MAC address, so a request carrying one gets `StatusInvalidArgument` rather than silently losing it |

The response carries the allocation (`IPAllocationInfo`): `owner` is its
device, and `created_at`, `updated_at` and `expires_at` are Unix seconds.

`GatewayReleaseIPRequest` (`0x0A`) needs only `ip_address`, as release does
on gRPC, REST and the CLI. `pool_id` is optional. When it is given, an address
held in a different pool answers `StatusNotFound` and is not released.
Releasing an address with no active allocation also answers `StatusNotFound`.

Deleting a pool that still has allocations answers `StatusInvalidRequest` with
the reason.

`OpGatewayListAllocations` (`0x0B`) lists only allocations that still hold their
address: active and reserved ones. The same rule applies on gRPC and REST: a
released or expired allocation is never listed. Every listed allocation carries its `status` on all
three transports (gRPC `IPAllocation.status`, REST `status`, QUIC
`IPAllocationInfo.status`).

## Client Usage

```bash
platformctl --transport quic sdn ipam pool list
platformctl --transport quic sdn ipam allocate --pool-id lab --device-id vm-123
platformctl --transport quic sdn ipam allocations --pool-id lab
```

## See Also

- [API Reference](api-reference.md) — Overview
- [Gateway QUIC API Reference](../../gateway/api.md)
