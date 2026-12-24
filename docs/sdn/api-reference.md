# SDN API Reference

> **Status: REFERENCE** · Last verified: 2026-10-15
> Index of the SDN service's transports.

## Overview

The SDN subsystem provides network management through multiple protocols.
The operations below are the gRPC `SDNService`'s (Unix socket included).
Not every operation is on every transport: the QUIC opcodes and the MCP
tools are listed on their pages, `GetPortState` has no gRPC method, and
`StreamFlowLogs` is gRPC only.

## Protocol-Specific Documentation

| Protocol | Documentation | Port | Use Case |
|----------|---------------|------|----------|
| REST | [api-reference-rest.md](api-reference-rest.md) | 8443 | Web clients, external systems |
| gRPC | [api-reference-grpc.md](api-reference-grpc.md) | 10443 | High-performance service-to-service |
| QUIC | [api-reference-quic.md](api-reference-quic.md) | 9444 | Low-latency, mobile clients |
| MCP | [api-reference-mcp.md](api-reference-mcp.md) | 9445 | AI/LLM integration |
| Unix Socket | [api-reference-unix.md](api-reference-unix.md) | /run/platformd.sock | Local IPC, CLI |

## Service Operations

### Bridge Operations

| Operation | Description |
|-----------|-------------|
| CreateBridge | Create a new OVS bridge |
| GetBridge | Get bridge details |
| DeleteBridge | Delete an OVS bridge |
| ListBridges | List all bridges |

### Port Operations

| Operation | Description |
|-----------|-------------|
| AddPort | Add port to a bridge |
| DeletePort | Remove port from bridge |
| GetPort | Get port details |
| ListPorts | List ports on a bridge |
| GetPortState | Get port admin state (REST, QUIC, MCP) |
| SetPortState | Set port admin state and ingress policing |
| GetPortStats | Get port statistics |

### Flow Operations

| Operation | Description |
|-----------|-------------|
| AddFlow | Add OpenFlow rule |
| DeleteFlow | Delete OpenFlow rule |
| ListFlows | List flows on bridge |
| FlushFlows | Delete all flows on a bridge |
| GetFlowStats | Get flow statistics |
| StreamFlowLogs | gRPC only: every second, one entry per flow on the bridge (cookie, actions, bytes) |

### VLAN Operations

| Operation | Description |
|-----------|-------------|
| CreateVLAN | Create VLAN |
| DeleteVLAN | Delete VLAN |
| ListVLANs | List VLANs |

### Port Authentication

| Operation | Description |
|-----------|-------------|
| AuthenticatePort | Refused (`FailedPrecondition`): authenticate a port with a device certificate (802.1X-style) |
| RevokePortAuth | Refused (`FailedPrecondition`): revoke port authentication |

Both operations are refused on every transport with
`policy.ErrPortAuthNotEnforced` until the switch enforces port authentication;
[api.md](api.md) §4 names what is missing and what each transport answers.

### Policy Operations

| Operation | Description |
|-----------|-------------|
| ApplyPolicy | Apply a network policy to a bridge |
| CreatePolicy | Create a policy; an ID already in use is refused |
| GetPolicy | Get a policy by ID or name |
| ListPolicies | List all policies |
| DeletePolicy | Delete a policy |

## Data Types

Resources are config + status pairs defined in
`pkg/api/grpc/proto/sdn.proto` (package `platform.v1`), e.g.:

```protobuf
message Bridge {
  string id = 1;
  BridgeConfig config = 2;      // name, type (OVS/LINUX/VXLAN), MTU, ...
  BridgeStatus status = 3;      // UP, DOWN, ERROR
  google.protobuf.Timestamp created_at = 4;
  google.protobuf.Timestamp updated_at = 5;
  repeated Port ports = 6;
  BridgeStats stats = 7;
}
```

`Port`, `Flow`, `VLAN`, and `Policy` follow the same shape. See the
[gRPC reference](api-reference-grpc.md) and the proto file for the
full message set.

## Error Codes

[api.md](api.md) §10 has the status mapping. The MCP tools answer with the status
code of the gRPC method they call.

## Authentication

The scopes each transport needs are in [api.md](api.md) §9.

## Network Zone Management

Zones are the underlay zones of the
[reference network](../architecture/reference-network.md): nine built-ins at
fixed offsets (policy tunable) and owner-defined zones at offsets 9–99. All
zone operations are available across REST, gRPC, QUIC, MCP, Unix socket,
embedded and CLI:

| Operation | REST | gRPC | CLI |
|-----------|------|------|-----|
| Create (owner-defined) | `POST /api/v1/sdn/zones` | `CreateNetworkZone` | `platformctl sdn zone create` |
| List (with numbering) | `GET /api/v1/sdn/zones` | `ListNetworkZones` | `platformctl sdn zone list` |
| Tune / replace | `PUT /api/v1/sdn/zones/{name}` | `UpdateNetworkZone` | `platformctl sdn zone update` |
| Delete / omit | `DELETE /api/v1/sdn/zones/{name}` | `DeleteNetworkZone` | `platformctl sdn zone delete` |

MCP tools: `gateway_zone_list`, `gateway_zone_create`, `gateway_zone_update`,
`gateway_zone_delete`.

Networks are zones: netplan derives one network per zone. The rules every mutation must satisfy are in [api.md](api.md) §5.

See the protocol-specific reference docs for full request/response schemas.
