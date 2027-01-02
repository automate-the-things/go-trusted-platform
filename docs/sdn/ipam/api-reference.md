# IPAM API Reference

> **Status: REFERENCE** · Last verified: 2026-12-23
> Every IPAM operation on every transport.

## Overview

IPAM (pools + allocations) is exposed through the **gateway service**
on every platform protocol. There is no standalone `IPAMService`; the
wire surface is the IPAM subset of `platform.v1.GatewayService`.

## Protocol-Specific Documentation

| Protocol | Documentation | Port | Use Case |
|----------|---------------|------|----------|
| REST | [api-reference-rest.md](api-reference-rest.md) | 8443 | Web clients, external systems |
| gRPC | [api-reference-grpc.md](api-reference-grpc.md) | 10443 | High-performance service-to-service |
| QUIC | [QUIC](#quic) | 9444 | Low-latency, mobile clients |
| MCP | [MCP](#mcp) | 9445 | AI/LLM integration |
| Unix Socket | [api-reference-unix.md](api-reference-unix.md) | /run/platformd.sock | Local IPC, CLI |

## Capabilities

REST paths are under `/api/v1/sdn/gateway/ipam`. The Unix socket carries the
gRPC methods, and the embedded Go transport dispatches the same ones. QUIC
sub-opcodes go under category `0x2F` or `0x3F`.

| Capability | REST | gRPC, Unix, embedded | QUIC | MCP | Scope |
|---|---|---|---|---|---|
| List pools | `GET /pools` (`?zone=`) | `ListIPAMPools` | `OpGatewayListIPAMPools` (`0x08`) | `gateway_ipam_pools` | `sdn:read` |
| Get pool | `GET /pools/{id}` | `GetIPAMPool` | `OpGatewayGetIPAMPool` (`0x0E`) | `gateway_ipam_pool_get` | `sdn:read` |
| Create pool | `POST /pools` | `CreateIPAMPool` | `OpGatewayCreateIPAMPool` (`0x0C`) | `gateway_ipam_pool_create` | `sdn:write` |
| Update pool | `PUT /pools/{id}` | `UpdateIPAMPool` | `OpGatewayUpdateIPAMPool` (`0x0F`) | `gateway_ipam_pool_update` | `sdn:write` |
| Delete pool | `DELETE /pools/{id}` | `DeleteIPAMPool` | `OpGatewayDeleteIPAMPool` (`0x0D`) | `gateway_ipam_pool_delete` | `sdn:delete` |
| List allocations | `GET /allocations` (`?pool_id=`) | `ListAllocations` | `OpGatewayListAllocations` (`0x0B`) | `gateway_ipam_allocations` | `sdn:read` |
| Allocate an address | `POST /allocations` | `AllocateIP` | `OpGatewayAllocateIP` (`0x09`) | `gateway_ipam_allocate` | `sdn:write` |
| Release an address | `DELETE /allocations/{ip}` | `ReleaseIP` | `OpGatewayReleaseIP` (`0x0A`) | `gateway_ipam_release` | `sdn:write` |

The scope is the one on gRPC, QUIC and MCP. The webservice's REST routes need the
`admin` role instead.

## Service Operations

### Pool Management

| Operation | Description |
|-----------|-------------|
| CreateIPAMPool | Create a pool (name, CIDR, gateway, zone, description, lease, allocation window) |
| GetIPAMPool | Get a pool by ID |
| UpdateIPAMPool | Update pool metadata and, optionally, its allocation window (CIDR is immutable) |
| DeleteIPAMPool | Delete a pool |
| ListIPAMPools | List pools (optional zone filter) |

### Allocation Window

Every pool returns, and create and update accept, its allocation window on
every transport:

| Field | Meaning |
|-------|---------|
| `reserved` | Prefixes (CIDR) that are never allocatable. The gateway is always reserved as well. |
| `range_start`, `range_end` | The dynamic window `AllocateIP` draws from; set both or neither (neither = the whole CIDR). |

`total` counts what can ever be allocated (usable addresses less reserved
ones). A reserved prefix or a range that does not fit the CIDR is refused
(gRPC `InvalidArgument`, REST 400, QUIC `StatusInvalidArgument`, MCP error).
Only QUIC's allocate takes a requested address (`ip_address`); gRPC, REST,
MCP and the CLI always draw from the window. A requested address that is
reserved is refused with `StatusInvalidArgument`. Updates replace
the window only when asked: gRPC and QUIC set `update_window`; REST, MCP and
the WebUI replace the fields present in the request and keep the rest.

### Allocations

| Operation | Description |
|-----------|-------------|
| AllocateIP | Allocate an IP from a pool to a device (optional hostname) |
| ReleaseIP | Release an allocated IP back to its pool |
| ListAllocations | List allocations (optionally per pool) |

## QUIC

IPAM operations ride the gateway QUIC surface: category opcode `0x2F`
(`OpGatewayCategory`) with the IPAM sub-opcodes, served on UDP port 9444
(mTLS). Category `0x3F` (`OpIPAMCategory`) takes the same eight sub-opcodes and
no other gateway operation. Payloads are msgpack-encoded structs from
`sdk/go/wire/quicwire/gateway_ipam.go`, handled in
`pkg/api/quic/gateway_handlers.go`.

The constants are in `sdk/go/wire/quicwire/gateway_opcodes.go`.

A list request carries `limit` (default 100, at most 1000) and no offset: the
response holds the first `limit` entries.

Pool payloads (`IPAMPoolInfo`) and the create request carry the allocation
window as `reserved`, `range_start` and `range_end`. The update request
replaces the window only when `update_window` is true, with exactly the
values given. A reserved requested address or a window that does not fit
the CIDR answers `StatusInvalidArgument` (`ErrGatewayIPAMWindow`). QUIC is
the only transport whose allocate takes a requested address.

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

### QUIC from the CLI

```bash
platformctl --transport quic sdn ipam pool list
platformctl --transport quic sdn ipam allocate --pool-id lab --device-id vm-123
platformctl --transport quic sdn ipam allocations --pool-id lab
```

## MCP

IPAM operations are exposed as gateway MCP tools
(`pkg/api/mcp/gateway_tools.go`), served via MCP (stdio / HTTPS, port
9445). A tool's result is a `CallToolResult` whose text block holds the tool's
JSON output ([daemon api.md](../../daemon/api.md) §1 "MCP tool results").

| Tool | Description |
|------|-------------|
| `gateway_ipam_pools` | List IPAM pools |
| `gateway_ipam_pool_get` | Get a pool by ID (`pool_id`) |
| `gateway_ipam_pool_create` | Create a pool (`name`, `cidr`, `gateway`, `zone`, `description`, `lease_duration_seconds`, `reserved`, `range_start`, `range_end`); there is no `id` argument, so the ID is generated |
| `gateway_ipam_pool_update` | Update a pool (`pool_id` plus the create fields other than `cidr`); `reserved`, `range_start`, `range_end` replace the window fields present (`[]`/`""` clear) |
| `gateway_ipam_pool_delete` | Delete a pool (`pool_id`) |
| `gateway_ipam_allocate` | Allocate an IP (`pool_id`, `device_id`, optional `hostname`); no requested address |
| `gateway_ipam_release` | Release an allocated IP (`ip`) |
| `gateway_ipam_allocations` | List allocations (optional `pool_id`) |

Input schemas are declared per tool in `pkg/api/mcp/gateway_tools.go`.
`gateway_ipam_pools` takes an optional `zone`. Most arguments are the CLI flag
in snake case (`--device-id` is `device_id`). Two differ: the `pool_id` of the
pool tools is the CLI's `--id`, and `lease_duration_seconds` is
`--lease-seconds`.

## CLI Reference

```bash
platformctl sdn ipam pool list [--zone storage]
platformctl sdn ipam pool get --id lab
platformctl sdn ipam pool create --id lab --name lab --cidr 198.18.9.0/24 --gateway 198.18.9.1 \
    --reserved 198.18.9.1/32 --range-start 198.18.9.50 --range-end 198.18.9.254
platformctl sdn ipam pool update --id lab --description "lab VMs"
platformctl sdn ipam pool update --id lab --range-start 198.18.9.100 --range-end 198.18.9.254
platformctl sdn ipam pool delete --id lab

platformctl sdn ipam allocate --pool-id lab --device-id vm-123 --hostname webserver
platformctl sdn ipam release --ip 198.18.9.50
platformctl sdn ipam allocations [--pool-id lab]
```

## Authentication

gRPC, QUIC and the daemon-only REST server authenticate with mTLS. The
webservice REST surface takes a platform session with the `admin` role
([REST](api-reference-rest.md)). The Unix socket authenticates with peer credentials and socket file
permissions.

## See Also

- [README](README.md) — IPAM overview
- [Architecture](architecture.md) — Allocator design
- [Configuration](configuration.md) — `sdn.ipam` YAML reference
- [Gateway API Reference](../../gateway/api.md)
