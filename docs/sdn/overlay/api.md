# VXLAN/EVPN overlay — API

> **Status: REFERENCE** · Last verified: 2026-12-27
> The overlay service on every transport.

## Operations and data types

Index of the overlay's transports.

### Overview

The VXLAN overlay subsystem provides management operations through
multiple protocols. All operations are available via REST, gRPC, QUIC,
MCP, and Unix Socket (gRPC over UDS).

### Service Operations

The overlay service exposes a read-mostly management surface over
platformd's overlay controller. The controller registers the local VTEP
itself; nothing feeds it remote VTEPs, tunnels or learned MACs, so the
VTEP list holds this node alone, the tunnel and MAC lists are empty,
`GetTunnelStats` answers not found and `ForgetMAC` always fails (see
[Overlay Controller](architecture.md#overlay-controller)). The remote
VTEPs and MACs EVPN delivers are the gateway's, read with
`platformctl sdn gateway overlay vteps` and `platformctl sdn gateway snapshot`.

| Operation | Description |
|-----------|-------------|
| GetOverlayStatus | Node ID, VTEP IP, VTEP/VNI/tunnel/MAC counts, health |
| ListVTEPs | List all known VTEPs |
| GetVTEP | Get VTEP details by node ID |
| ListVNIs | List all configured VNIs |
| CreateVNI | Create a VNI with VLAN mapping; when `sdn.environment.id` is set to E, the VNI must lie in that environment's block (E·100000+1 to E·100000+99999) |
| DeleteVNI | Delete a VNI |
| ListTunnels | List VXLAN tunnels (optional VNI filter) |
| GetTunnelStats | Get tunnel counters for a remote VTEP + VNI |
| ListRemoteMACs | List MACs learned from remote VTEPs (optional VNI filter) |
| ForgetMAC | Remove a learned MAC from the FDB |

### Data Types

From `pkg/api/grpc/proto/overlay.proto`:

```protobuf
message VTEPInfo {
  string node_id = 1;
  string ip = 2;
  bool healthy = 3;
  google.protobuf.Timestamp last_seen = 4;
  repeated uint32 vnis = 5;
  uint32 mac_count = 6;
  uint64 bytes_sent = 7;
  uint64 bytes_recv = 8;
}

message VNIConfig {
  uint32 vni = 1;
  uint32 vlan = 2;
  string name = 3;
  map<string, string> labels = 4;
}

message VNI {
  string id = 1;
  VNIConfig config = 2;
  google.protobuf.Timestamp created_at = 3;
  uint32 mac_count = 4;
}

message TunnelInfo {
  string local_vtep = 1;
  string remote_vtep = 2;
  uint32 vni = 3;
  string state = 4;
  uint64 bytes_tx = 5;
  uint64 bytes_rx = 6;
}

message RemoteMACEntry {
  string mac = 1;
  uint32 vni = 2;
  string remote_vtep = 3;
  google.protobuf.Timestamp learned_at = 4;
}

message OverlayStatus {
  string node_id = 1;
  string vtep_ip = 2;
  uint32 vtep_count = 3;
  uint32 vni_count = 4;
  uint32 tunnel_count = 5;
  uint32 remote_mac_count = 6;
  bool healthy = 7;
  uint32 vxlan_port = 8;
  uint32 underlay_mtu = 9;
}
```

`CreateVNI` stores only `vni` and `vlan`; `name` and `labels` are accepted
and dropped.

`OverlayStatus` carries no ND suppression counters. ND suppression runs in
the gateway overlay mode, and its counters are on that handler's status
(`OverlayModeStatus.NDSuppression` and `NDCounters`, see
[ND suppression](../../gateway/engineering.md#nd-suppression)). gatewayd's
`overlay` service reports `NDCounters` in the overlay section of the gateway
telemetry snapshot (`nd_counters`), served on every transport
([gateway API](../../gateway/api.md)) and by `platformctl sdn gateway snapshot`.

### REST API Quick Reference

Base URL: `https://localhost:8443/api/v1/overlay` (the webservice; the
daemon-only REST stack uses `/api/v1/sdn/overlay`, see
[REST reference](#rest-reference))

```http
GET    /status                          # Overlay status
GET    /vteps                           # List all VTEPs
GET    /vteps/{nodeId}                  # Get VTEP by node ID
GET    /vnis                            # List all VNIs
POST   /vnis                            # Create VNI
DELETE /vnis/{vni}                      # Delete VNI
GET    /tunnels[?vni=N]                 # List tunnels (optional VNI filter)
GET    /tunnels/stats?remote_vtep=IP&vni=N  # Tunnel counters
GET    /macs[?vni=N]                    # List remote MACs (optional VNI filter)
DELETE /macs?mac=MAC&vni=N              # Forget a learned MAC
```

### gRPC API Quick Reference

```protobuf
service OverlayService {
  rpc ListVTEPs(ListVTEPsRequest) returns (ListVTEPsResponse);
  rpc GetVTEP(GetVTEPRequest) returns (GetVTEPResponse);
  rpc CreateVNI(CreateVNIRequest) returns (CreateVNIResponse);
  rpc DeleteVNI(DeleteVNIRequest) returns (DeleteVNIResponse);
  rpc ListVNIs(ListVNIsRequest) returns (ListVNIsResponse);
  rpc ListTunnels(ListTunnelsRequest) returns (ListTunnelsResponse);
  rpc GetTunnelStats(GetTunnelStatsRequest) returns (GetTunnelStatsResponse);
  rpc ListRemoteMACs(ListRemoteMACsRequest) returns (ListRemoteMACsResponse);
  rpc ForgetMAC(ForgetMACRequest) returns (ForgetMACResponse);
  rpc GetOverlayStatus(GetOverlayStatusRequest) returns (GetOverlayStatusResponse);
}
```

### CLI Reference

```bash
# Status
platformctl sdn overlay status

# VTEPs
platformctl sdn overlay vtep list
platformctl sdn overlay vtep get node-001

# VNIs
platformctl sdn overlay vni list
platformctl sdn overlay vni create --vni 1000100 --vlan 100 --name production
platformctl sdn overlay vni delete 1000100

# Tunnels
platformctl sdn overlay tunnel list [--vni 1000100]

# MACs
platformctl sdn overlay mac list [--vni 1000100]
platformctl sdn overlay mac forget aa:bb:cc:dd:ee:ff --vni 1000100
```

## gRPC reference

The overlay operations over gRPC.

### Overview

| Property | Value |
|----------|-------|
| Service | `platform.v1.OverlayService` |
| Port | 10443 (TLS) |
| Proto | `pkg/api/grpc/proto/overlay.proto` |

### Service Definition

```protobuf
service OverlayService {
  // VTEP management
  rpc ListVTEPs(ListVTEPsRequest) returns (ListVTEPsResponse);
  rpc GetVTEP(GetVTEPRequest) returns (GetVTEPResponse);

  // VNI management
  rpc CreateVNI(CreateVNIRequest) returns (CreateVNIResponse);
  rpc DeleteVNI(DeleteVNIRequest) returns (DeleteVNIResponse);
  rpc ListVNIs(ListVNIsRequest) returns (ListVNIsResponse);

  // Tunnel monitoring
  rpc ListTunnels(ListTunnelsRequest) returns (ListTunnelsResponse);
  rpc GetTunnelStats(GetTunnelStatsRequest) returns (GetTunnelStatsResponse);

  // MAC table
  rpc ListRemoteMACs(ListRemoteMACsRequest) returns (ListRemoteMACsResponse);
  rpc ForgetMAC(ForgetMACRequest) returns (ForgetMACResponse);

  // Status
  rpc GetOverlayStatus(GetOverlayStatusRequest) returns (GetOverlayStatusResponse);
}
```

### Messages

```protobuf
message GetVTEPRequest      { string node_id = 1; }
message CreateVNIRequest    { VNIConfig config = 1; }
message DeleteVNIRequest    { uint32 vni = 1; }
message ListTunnelsRequest  { uint32 vni = 1; }          // 0 for all VNIs
message GetTunnelStatsRequest {
  string remote_vtep = 1;
  uint32 vni = 2;
}
message ListRemoteMACsRequest { uint32 vni = 1; }        // 0 for all VNIs
message ForgetMACRequest {
  string mac = 1;
  uint32 vni = 2;
}
```

See [Operations and data types](#operations-and-data-types) for the shared data types
(`VTEPInfo`, `VNIConfig`, `VNI`, `TunnelInfo`, `RemoteMACEntry`,
`OverlayStatus`).

`CreateVNI` answers `InvalidArgument` for a missing config, a VNI outside
1-16777215, or a `vlan` above 4094 (0 maps no VLAN), and `Unavailable`
when the overlay controller is absent or stopped. A VNI that already exists,
or one outside the environment's block (`overlay.ErrVNIOutsideEnvironment`),
answers `Internal`, and so does `DeleteVNI` for an unknown VNI. It stores
only `vni` and `vlan`: `name` and `labels` are dropped. `GetTunnelStats` requires
`remote_vtep` (`InvalidArgument`) and answers `NotFound` when no tunnel
matches; a `vni` of 0 matches the first tunnel to that VTEP. `ForgetMAC`
requires `mac` and a non-zero `vni` (`InvalidArgument`) and answers `Internal`
for a MAC that is not learned. `GetOverlayStatus` still answers when the
controller is stopped; every other method answers `Unavailable`.

The list, get and status methods need the scope `sdn:read`, `CreateVNI` and
`ForgetMAC` need `sdn:write`, and `DeleteVNI` needs `sdn:delete`.

### Example (grpcurl)

```bash
# Overlay status
grpcurl -cacert ca.pem -cert client.pem -key client.key \
  localhost:10443 platform.v1.OverlayService/GetOverlayStatus

# Create a VNI
grpcurl -cacert ca.pem -cert client.pem -key client.key \
  -d '{"config": {"vni": 1000100, "vlan": 100, "name": "production"}}' \
  localhost:10443 platform.v1.OverlayService/CreateVNI

# Forget a MAC
grpcurl -cacert ca.pem -cert client.pem -key client.key \
  -d '{"mac": "aa:bb:cc:dd:ee:ff", "vni": 1000100}' \
  localhost:10443 platform.v1.OverlayService/ForgetMAC
```

## REST reference

The overlay REST routes.

### Overview

Two REST stacks serve the overlay, and which one runs depends on how
platformd starts:

| Property | Webservice (platformd with the webservice) | Daemon-only REST (`serve --enable-rest`) |
|----------|--------------------------------------------|------------------------------------------|
| Base Path | `/api/v1/overlay` | `/api/v1/sdn/overlay` |
| Handlers | `pkg/webservice/v1/rest/overlay/router.go`, backed by the gRPC `OverlayService` | `pkg/api/rest/overlay_handlers.go`, backed by `pkg/api/daemon/overlay_rest_adapter.go` |
| Authentication | platform session, admin role | mTLS (the daemon-only mode refuses to start without `--enable-mtls`) |
| Response body | the platform envelope (`{code, error, success, payload}`) around the protobuf message | bare JSON |

The webservice sets the daemon's own REST server off
(`pkg/daemon/commands/serve.go`). Both stacks drive the one overlay
controller every other transport uses.

### Webservice Endpoints

| Method and path | gRPC method | Notes |
|-----------------|-------------|-------|
| `GET /api/v1/overlay/status` | `GetOverlayStatus` | |
| `GET /api/v1/overlay/vteps` | `ListVTEPs` | |
| `GET /api/v1/overlay/vteps/{nodeId}` | `GetVTEP` | |
| `GET /api/v1/overlay/vnis` | `ListVNIs` | |
| `POST /api/v1/overlay/vnis` | `CreateVNI` | body is `CreateVNIRequest`; `201` |
| `DELETE /api/v1/overlay/vnis/{vni}` | `DeleteVNI` | `{vni:[0-9]+}`: a non-numeric VNI is `404` |
| `GET /api/v1/overlay/tunnels?vni=N` | `ListTunnels` | `vni` optional (0 = all) |
| `GET /api/v1/overlay/tunnels/stats?remote_vtep=IP&vni=N` | `GetTunnelStats` | |
| `GET /api/v1/overlay/macs?vni=N` | `ListRemoteMACs` | `vni` optional (0 = all) |
| `DELETE /api/v1/overlay/macs?mac=MAC&vni=N` | `ForgetMAC` | |

```http
POST /api/v1/overlay/vnis
Content-Type: application/json

{"config": {"vni": 1000100, "vlan": 100}}
```

`vni` is required (1-16777215) and `vlan` is optional (0-4094). The
`name` and `labels` fields of `VNIConfig` are accepted and not stored.
gRPC status codes map to HTTP statuses: `InvalidArgument` is `400`,
`NotFound` `404`, `Unavailable` `503`, `Internal` `500`. Creating a VNI that
exists or lies outside the environment's block, and deleting an unknown one,
are `Internal`.

### Daemon-only REST Endpoints

#### Status

```http
GET /api/v1/sdn/overlay/status
```

Returns the overlay status: node ID, VTEP IP, VTEP/VNI/tunnel/remote-MAC
counts, health flag, VXLAN port, and a timestamp.

#### VTEP Endpoints

```http
GET /api/v1/sdn/overlay/vteps
```

Returns `{"vteps": [...], "count": N, "timestamp": ...}` where each VTEP
carries `node_id`, `ip`, `healthy`, `last_seen` and `vnis`. This stack has no
MAC or byte counters for a VTEP.

```http
GET /api/v1/sdn/overlay/vteps/{node_id}
```

Returns one VTEP by node ID. `404` when unknown.

#### VNI Endpoints

```http
GET /api/v1/sdn/overlay/vnis
```

Returns `{"vnis": [...], "count": N, "timestamp": ...}`.

```http
POST /api/v1/sdn/overlay/vnis
Content-Type: application/json

{
  "vni": 1000100,
  "vlan": 100
}
```

Creates a VNI. `vni` is required (1-16777215); `vlan` is optional (0-4094,
0 maps no VLAN). `name` and `labels` are accepted and not stored. Returns
`201` with the created VNI, `400` for a VNI or VLAN out of range,
`409` for a VNI that exists, or `500` for one outside the environment's block.

```http
DELETE /api/v1/sdn/overlay/vnis/{vni}
```

Deletes a VNI. Returns an action response
(`resource_type: "vni"`, `action: "delete"`, `success: true`).

#### Tunnel Endpoints

```http
GET /api/v1/sdn/overlay/tunnels
GET /api/v1/sdn/overlay/tunnels?vni=1000100
```

Lists VXLAN tunnels, optionally filtered by VNI. Each tunnel carries
`local_vtep`, `remote_vtep`, `vni`, `state`, `bytes_tx`, `bytes_rx`. This
stack has no tunnel statistics route.

#### MAC Endpoints

```http
GET /api/v1/sdn/overlay/macs
GET /api/v1/sdn/overlay/macs?vni=1000100
```

Lists MACs learned from remote VTEPs (`mac`, `vni`, `remote_vtep`,
`learned_at`), optionally filtered by VNI.

```http
DELETE /api/v1/sdn/overlay/macs/{mac}?vni=1000100
```

Removes a learned MAC from the FDB. The MAC in the path may be
URL-encoded; `vni` is passed as a query parameter. A request without `vni`
looks in VNI 0, so it finds no MAC.

#### Error Responses

| Status | Meaning |
|--------|---------|
| 400 | Invalid VNI / VLAN / MAC / node ID, missing required field |
| 404 | VTEP, VNI, or MAC not found |
| 409 | VNI already exists |
| 500 | Any other controller error, such as a VNI outside the environment's block |
| 503 | Overlay service not available |

## QUIC reference

The overlay opcodes of the platform QUIC protocol.

### Overview

| Property | Value |
|----------|-------|
| Transport | QUIC (UDP 9444, mTLS) |
| Encoding | msgpack request/response frames |
| Category opcode | `0x2E` (Overlay) |
| Handler source | `pkg/api/quic/overlay_handlers.go` |

Overlay requests use the extended-opcode scheme: the category opcode
`0x2E` selects the overlay handler and a sub-opcode selects the
operation.

### Operations

| Sub-opcode | Operation | Description |
|-----------|-----------|-------------|
| `0x01` | Status | Overlay status (node ID, VTEP, counts, health) |
| `0x02` | ListVTEPs | List all known VTEPs |
| `0x03` | GetVTEP | Get VTEP by ID |
| `0x04` | ListVNIs | List configured VNIs |
| `0x05` | CreateVNI | Create a VNI |
| `0x06` | DeleteVNI | Delete a VNI |
| `0x07` | ListTunnels | List VXLAN tunnels |
| `0x08` | ListMACs | List learned MACs (VNI filter) |
| `0x09` | ForgetMAC | Remove a learned MAC |
| `0x0A` | TunnelStats | One tunnel's counters (remote VTEP, optional VNI) |

### Payload Types

Payloads are msgpack-encoded structs defined in
`sdk/go/wire/quicwire/overlay.go`, shared by the daemon handler and the SDK
QUIC adapter. For example the status response:

```go
type OverlayStatusInfo struct {
    Enabled      bool   `codec:"enabled"`
    NodeID       string `codec:"node_id,omitempty"`
    Mode         string `codec:"mode"`
    LocalVTEP    string `codec:"local_vtep"`
    VXLANPort    uint16 `codec:"vxlan_port,omitempty"`
    VTEPCount    int    `codec:"vtep_count"`
    VNICount     int    `codec:"vni_count"`
    TunnelCount  int    `codec:"tunnel_count"`
    MACCount     int    `codec:"mac_count"`
    UplinkIface  string `codec:"uplink_iface,omitempty"`
    MTU          int    `codec:"mtu"`
    EncapType    string `codec:"encap_type"`
    HealthStatus string `codec:"health_status"`
}
```

`CreateVNI` takes `OverlayCreateVNIRequest`; its `VLAN` field (0-4094, 0 maps
no VLAN) reaches the controller's `VNIConfig`. The VNI must lie in the
environment's block.

List requests carry `limit` and `offset`; a page holds 100 entries by default
and at most 1000, and a negative offset is refused with `InvalidRequest`. List
responses carry `count`, the length of the page, and `total`, the number of
entries in all. `ListTunnels` and `ListMACs` return only the given VNI when
`vni` is non-zero. The SDK QUIC adapter pages until it holds `total` entries,
so `Overlay().List*` returns every entry.

### Errors

Typed sentinel errors map onto QUIC error frames, including: overlay
service not available, VTEP/VNI/MAC/tunnel not found, VNI already exists,
invalid VNI (must be 1-16777215), invalid VLAN (must be 0-4094; answered
`StatusInvalidArgument`, the class REST answers 400 for), invalid MAC
address format, and a missing or malformed remote VTEP address.

`TunnelStats` takes `{remote_vtep, vni}` (`OverlayTunnelStatsRequest`); a
VNI of 0 selects the first tunnel to the remote VTEP. It answers
`{tunnel, timestamp}` with the tunnel gRPC `GetTunnelStats` returns, or
NotFound when no tunnel matches.

### Client Usage

The platformctl CLI exercises this surface with
`--transport quic`:

```bash
platformctl --transport quic sdn overlay status
platformctl --transport quic sdn overlay vni create --vni 1000100 --vlan 100
```

## MCP reference

The overlay tools of the platform MCP server.

### Overview

| Property | Value |
|----------|-------|
| Transport | MCP (stdio / HTTPS, port 9445) |
| Tool source | `pkg/api/mcp/overlay_tools.go` |
| Result | `CallToolResult`; the tool's JSON output is its text block ([daemon api.md](../../daemon/api.md) §1 "MCP tool results") |

The overlay MCP tools mirror the overlay CLI/gRPC surface. Every tool answers
from the overlay controller the gRPC, REST and QUIC overlay services use
(`pkg/api/daemon/overlay_mcp_bindings.go`).

Each tool requires the scope its gRPC twin requires (`pkg/api/mcp/tool_permissions.go`):
`sdn:read` for the status, list, get and `overlay_tunnel_stats` tools,
`sdn:write` for `overlay_vni_create` and `overlay_mac_forget`, and
`sdn:delete` for `overlay_vni_delete`.

The SDK MCP transport (`sdk/go/transport/mcp/overlay.go`) maps every
`OverlayService` method onto these tools, so `Overlay()` works over MCP.

### Tools

#### overlay_status

Get the current status of the overlay network including node ID, VTEP
IP, and counts of VTEPs, VNIs, tunnels, and remote MACs.

No arguments.

#### overlay_vtep_list

List all known VTEP endpoints in the overlay network.

No arguments.

#### overlay_vtep_get

Get detailed information about a specific VTEP by its node ID.

| Argument | Type | Required | Description |
|----------|------|----------|-------------|
| node_id | string | yes | The node ID of the VTEP to retrieve |

#### overlay_vni_list

List all configured VNIs in the overlay network.

No arguments.

#### overlay_vni_create

Create a new VNI for overlay network segmentation.

| Argument | Type | Required | Description |
|----------|------|----------|-------------|
| vni | integer | yes | The VNI number (1-16777215, and inside the environment's block) |
| vlan | integer | no | The VLAN ID to map to this VNI (0-4094) |
| name | string | no | Accepted but not stored: the overlay keeps no VNI name (gRPC drops it too) |

#### overlay_vni_delete

Delete a VNI from the overlay network.

| Argument | Type | Required | Description |
|----------|------|----------|-------------|
| vni | integer | yes | The VNI number to delete |

#### overlay_tunnel_list

List all VXLAN tunnels with an optional VNI filter.

| Argument | Type | Required | Description |
|----------|------|----------|-------------|
| vni | integer | no | Optional VNI to filter tunnels by |

#### overlay_tunnel_stats

Get one tunnel's counters (bytes sent and received), the tunnel gRPC
`GetTunnelStats` returns.

| Argument | Type | Required | Description |
|----------|------|----------|-------------|
| remote_vtep | string | yes | The remote VTEP IP address |
| vni | integer | no | The tunnel's VNI; 0 or omitted selects the first tunnel to the remote VTEP |

#### overlay_mac_list

List learned remote MAC addresses with an optional VNI filter.

| Argument | Type | Required | Description |
|----------|------|----------|-------------|
| vni | integer | no | Optional VNI to filter MAC addresses by |

#### overlay_mac_forget

Remove a learned MAC address from the forwarding table.

| Argument | Type | Required | Description |
|----------|------|----------|-------------|
| mac | string | yes | The MAC address to forget (e.g., 00:11:22:33:44:55) |
| vni | integer | yes | The VNI the MAC address belongs to |

### Errors

Tool failures return typed overlay errors, and these errors of the controller
are mapped onto them. Any other controller error, such as
`overlay.ErrVNIOutsideEnvironment`, passes through as it is. A `vni` or `vlan`
that is a fraction or is not a number is refused with `InvalidArgument` by an
error that names the argument; a decimal string is read as its number:

| Code | Class | Cause |
|------|-------|-------|
| `OVERLAY_SERVICE_UNAVAILABLE` | Unavailable | No overlay controller (overlay disabled) |
| `OVERLAY_CONTROLLER_NOT_RUNNING` | FailedPrecondition | Controller stopped (`overlay_status` still answers, `healthy: false`) |
| `OVERLAY_NODE_ID_REQUIRED`, `OVERLAY_VNI_REQUIRED`, `OVERLAY_MAC_REQUIRED`, `OVERLAY_REMOTE_VTEP_REQUIRED` | InvalidArgument | Required argument missing |
| `OVERLAY_INVALID_REMOTE_VTEP` | InvalidArgument | Remote VTEP is not an IP address |
| `OVERLAY_INVALID_VNI` | InvalidArgument | VNI outside 1-16777215 |
| `OVERLAY_INVALID_VLAN` | InvalidArgument | VLAN outside 0-4094 |
| `OVERLAY_INVALID_MAC` | InvalidArgument | Malformed or rejected MAC address |
| `OVERLAY_VNI_ALREADY_EXISTS` | AlreadyExists | VNI already configured |
| `OVERLAY_VTEP_NOT_FOUND`, `OVERLAY_VNI_NOT_FOUND`, `OVERLAY_MAC_NOT_FOUND`, `OVERLAY_TUNNEL_NOT_FOUND` | NotFound | No such VTEP, VNI, learned MAC or tunnel |

## Unix socket reference

How to reach the overlay operations over the local socket.

### Overview

| Property | Value |
|----------|-------|
| Transport | gRPC over Unix domain socket |
| Socket | `/run/platformd.sock` |
| Service | `platform.v1.OverlayService` |
| Authentication | Unix peer credentials (SO_PEERCRED) + socket file permissions |

The Unix transport serves the **same gRPC service** as TCP port 10443 —
see [gRPC API Reference](#grpc-reference) for the service
definition and messages. It is intended for local IPC; the server
authenticates callers with Unix peer credentials, and socket file
permissions gate which users/groups may connect at all.

### Client Usage

#### platformctl

```bash
# Force the unix transport explicitly (also selectable via
# PLATFORMCTL_TRANSPORT=unix)
platformctl --transport unix sdn overlay status
platformctl --transport unix sdn overlay vtep list
platformctl --transport unix sdn overlay vni create --vni 1000100 --vlan 100
```

#### Go (platform SDK)

Use the platform Go SDK (`sdk/go`), which knows how to dial the Unix
socket with the platform's Unix transport credentials — the same path
the CLI uses. Raw `grpc.NewClient` dials without those credentials are
not supported.
