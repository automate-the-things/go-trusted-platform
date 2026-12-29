# IPAM gRPC API Reference

> **Status: REFERENCE** · Last verified: 2026-12-27
> IPAM over gRPC, as part of `platform.v1.GatewayService`.

There is no standalone `IPAMService` — IPAM operations are part of
`platform.v1.GatewayService` in `pkg/api/grpc/proto/gateway.proto`,
served on TCP port 10443 (mTLS).

## IPAM RPCs

```protobuf
service GatewayService {
  // IPAM pool management
  rpc CreateIPAMPool(CreateIPAMPoolRequest) returns (CreateIPAMPoolResponse);
  rpc GetIPAMPool(GetIPAMPoolRequest) returns (GetIPAMPoolResponse);
  rpc UpdateIPAMPool(UpdateIPAMPoolRequest) returns (UpdateIPAMPoolResponse);
  rpc DeleteIPAMPool(DeleteIPAMPoolRequest) returns (DeleteIPAMPoolResponse);
  rpc ListIPAMPools(ListIPAMPoolsRequest) returns (ListIPAMPoolsResponse);

  // IPAM allocations
  rpc AllocateIP(AllocateIPRequest) returns (AllocateIPResponse);
  rpc ReleaseIP(ReleaseIPRequest) returns (ReleaseIPResponse);
  rpc ListAllocations(ListAllocationsRequest) returns (ListAllocationsResponse);
}
```

Pools carry an ID, display name, CIDR (immutable after creation),
gateway address, zone, description, default lease duration, inactivity
timeout, and the allocation window: `reserved` (never-allocatable prefixes; the gateway is
always reserved), `range_start` and `range_end` (the dynamic window
`AllocateIP` draws from). `UpdateIPAMPoolRequest` replaces the window only
when `update_window` is true, with exactly the values given (empty clears).
Set `range_start` and `range_end` together or leave both empty; without them
`AllocateIP` draws from the whole CIDR. The other fields of an update follow
these rules:

- an empty `name` or `gateway` keeps the current value;
- `zone` and `description` are always replaced, so an empty value clears them;
- a duration of 0 or more replaces the current one, and 0 means never expire; a
  negative duration keeps it.

A reserved prefix or a window that does not fit the CIDR is
`InvalidArgument`. `CreateIPAMPoolRequest.id` is generated server-side when
empty. Allocations associate an IP with a device ID and optional hostname;
`AllocateIPRequest` has no requested-address field. `ListIPAMPoolsRequest.zone`
and `ListAllocationsRequest.pool_id` are optional filters; `ListAllocations`
returns only allocations whose status is `active` or `reserved`.

## Scopes and errors

The Get and List calls need the scope `sdn:read`, `DeleteIPAMPool` needs
`sdn:delete`, and the other calls, `ReleaseIP` among them, need `sdn:write`.

| Code | Cause |
|------|-------|
| `InvalidArgument` | A required field is missing (`name` and `cidr` to create a pool, `id`, `pool_id`, `device_id`, `ip`), an address or prefix does not parse, or the gateway lies outside the CIDR |
| `NotFound` | No such pool or allocation |
| `AlreadyExists` | The pool ID or name is taken, or the CIDR overlaps another pool |
| `FailedPrecondition` | `DeleteIPAMPool` on a pool that still has active allocations |
| `ResourceExhausted` | The pool has no free address |
| `Unavailable` | IPAM is not configured on this node, or its storage cannot be reached |
| `Internal` | Any other failure |

## Usage Example (Go)

```go
import platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"

client := platformv1.NewGatewayServiceClient(conn)

pools, err := client.ListIPAMPools(ctx, &platformv1.ListIPAMPoolsRequest{})

pool, err := client.CreateIPAMPool(ctx, &platformv1.CreateIPAMPoolRequest{
    Id:         "lab",
    Name:       "lab",
    Cidr:       "198.18.9.0/24",
    Gateway:    "198.18.9.1",
    Reserved:   []string{"198.18.9.1/32"},
    RangeStart: "198.18.9.50",
    RangeEnd:   "198.18.9.254",
})

alloc, err := client.AllocateIP(ctx, &platformv1.AllocateIPRequest{
    PoolId:   "lab",
    DeviceId: "vm-123",
    Hostname: "webserver",
})
```

## See Also

- [API Reference](api-reference.md) — Overview
- [Gateway gRPC API Reference](../../gateway/api.md)
