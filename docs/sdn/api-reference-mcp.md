# SDN MCP API Reference

> **Status: REFERENCE** · Scope: the SDN tools of the platform MCP server · Last verified: 2026-12-23

Transport: MCP (stdio / HTTPS, port 9445). A tool's result is a
`CallToolResult` whose text block holds the tool's JSON output
([daemon api.md](../daemon/api.md) §1 "MCP tool results").

Tool definitions live in `pkg/api/mcp/tools.go`. Each tool's OAuth scope
(`sdn:read`, `sdn:write` or `sdn:delete`) is mapped in
`pkg/api/mcp/tool_permissions.go` and is the scope of its gRPC twin (`pkg/api/grpc/method_permissions.go`). A
tool with no mapping is refused before it runs (`AuthErrorToolNotClassified`);
every SDN tool has one. Objects are addressed by name: `bridge_name`,
`port_name`, `flow_id`, `vlan_id` and `policy_id`. A `vlan_id` that is no whole
number from 1 to 4095 is `InvalidArgument` before the service is called.

No tool lists ports, creates a policy only when its ID is free
(`CreatePolicy`), or streams flow logs (`StreamFlowLogs`).

## Tools

### Bridges

| Tool | Description |
|------|-------------|
| `sdn_list_bridges` | List all OVS bridges |
| `sdn_create_bridge` | Create an OVS bridge |
| `sdn_delete_bridge` | Delete an OVS bridge |

### Ports

| Tool | Description |
|------|-------------|
| `sdn_add_port` | Add a port to an OVS bridge |
| `sdn_delete_port` | Delete a port from an OVS bridge |
| `sdn_get_port_state` | Get the state of an OVS port |
| `sdn_set_port_state` | Set a port's admin state (`up`/`down`) and optional ingress policing (`ingress_rate` bps, `ingress_burst` bits) and egress shaping (`egress_rate` bps, `egress_burst` bits) |
| `sdn_get_port_stats` | Get statistics for a port (`port_name`); scope `sdn:read` |
| `sdn_authenticate_port` | Refused, see below; scope `sdn:write` |
| `sdn_revoke_port_auth` | Refused, see below; scope `sdn:write` |

The port-authentication tools carry gRPC's scope, `sdn:write`, and refuse
every call with `policy.ErrPortAuthNotEnforced`, class `FailedPrecondition`,
as gRPC does: nothing enforces port authentication on the switch, so answering
"authenticated" or "revoked" would be a false security claim. A caller without
`sdn:write` is denied first (`PermissionDenied`). See
[api.md](api.md#4-port-authentication-and-policy). The SDK's MCP transport does not map
`AuthenticatePort` or `RevokePortAuth`; it answers `Unimplemented`.

### Flows

| Tool | Scope | Description |
|------|-------|-------------|
| `sdn_add_flow` | `sdn:write` | Add a flow rule to a bridge; answers `{"success": true, "flow": <Flow>}` |
| `sdn_delete_flow` | `sdn:delete` | Delete a flow rule (`flow_id`) from a bridge |
| `sdn_list_flows` | `sdn:read` | List all flows on a bridge |
| `sdn_flush_flows` | `sdn:write` | Delete all flows on a bridge; answers `deleted_count` |
| `sdn_get_flow_stats` | `sdn:read` | Get the statistics of one flow (`bridge_name`, `flow_id`) |

`sdn_add_flow` takes the gRPC `FlowConfig` fields as its arguments, under
their proto names: `table`, `priority`, `match`, `actions`, `idle_timeout`,
`hard_timeout` and `metadata`, with the bridge as `bridge_name`. Enums are
given by name (`FLOW_TABLE_0`, `FLOW_ACTION_OUTPUT`) or number. The body is
decoded strictly: an unknown field, a wrong type or an unknown enum name is
refused with `InvalidArgument` before anything reaches the switch, and so is
an argument outside `FlowConfig` other than `bridge_name` and the token (a
misspelt `mtch`, or a `flow` wrapper).

### VLANs

| Tool | Scope | Description |
|------|-------|-------------|
| `sdn_create_vlan` | `sdn:write` | Create a VLAN on a bridge; answers `{"success": true, "vlan": <VLAN>}` |
| `sdn_delete_vlan` | `sdn:delete` | Delete a VLAN from a bridge |
| `sdn_list_vlans` | `sdn:read` | List all VLANs on a bridge |

The flow, VLAN and port-statistics tools call the same `SDNService` as gRPC,
so they answer what gRPC answers and fail with its error class: `NotFound`
for an unknown bridge, port, flow or VLAN, `InvalidArgument` for a missing
bridge or a VLAN ID that is no whole number from 1 to 4095. SDN objects carry no tenant on any
transport: every caller holding the scope sees and changes every bridge's
flows and VLANs.

### Topology

| Tool | Scope | Description |
|------|-------|-------------|
| `sdn_get_topology` | `sdn:read` | Get each host's bridges, the ports of each bridge, and the links between bridges and between hosts |

The arguments are the gRPC `GetNetworkTopologyRequest` under its proto field
names: an optional `pagination` with `page`, `page_size`, `sort_by` (`id` or
`name`) and `ascending`. The page is of hosts, and without `page_size` the tool
answers every host. The result is the gRPC `GetNetworkTopologyResponse` in the
same form: `{"topology": {"hosts": [...], "links": [...], "pagination": {...}}}`.

A host whose record is more than 90 seconds old is listed as not answering, with
what it last had. A tenant's caller gets only its own ports, with their bridges
and hosts. The fields and what each caller gets are in
[api.md](api.md#network-topology).

### Policies

| Tool | Description |
|------|-------------|
| `sdn_apply_policy` | Create a network policy, or replace the one `id` names (`name` required, plus `id`, `description`, `type`, `priority`, `enabled`, `rules`, `targets`, `schedule`) |
| `sdn_get_policy` | Get a network policy by ID or name (`policy_id`) |
| `sdn_list_policies` | List network policies, optionally filtered by `type` and `target_id`; returns `{"policies": [...]}` |
| `sdn_delete_policy` | Delete a network policy by ID or name (`policy_id`); scope `sdn:delete` |

The policy tools take and return a flat snake_case policy document (`id`,
`name`, `type`, `priority`, `status`, `rules`, `targets`, ...) with short enum
names (`acl`, `bridge`, `deny`), not the proto JSON shape of the REST routes.
They call the same `SDNService` as REST and gRPC, so they see every policy
created on any other transport. A get or delete of an unknown policy fails with
`NotFound` and names the requested policy.

### Related Tool Families

- Underlay zones: `gateway_zone_list`, `gateway_zone_create`,
  `gateway_zone_update`, `gateway_zone_delete` (the zone object and its rules
  are in [api.md](api.md#5-network-zones))
- Overlay: `overlay_*` tools — see
  [MCP reference](overlay/api.md#mcp-reference)
- Load balancer: `gateway_lb_status`, `gateway_lb_vip_add`,
  `gateway_lb_vip_remove`, `gateway_lb_vip_get`, `gateway_lb_vip_list`,
  `gateway_lb_vip_set_backends`
- Performance: `gateway_perf_flows`, `gateway_perf_datapath`,
  `gateway_perf_conntrack`

## Input Schemas

Each tool declares a JSON schema for its arguments in
`pkg/api/mcp/tools.go`.

## Errors

A failed tool answers a JSON-RPC error whose code is the gRPC error class:
`InvalidArgument` `-32602`, `PermissionDenied` `-32003`, `Unavailable` (no SDN
service) `-32004`, `NotFound` `-32005`, `AlreadyExists` `-32006`,
`FailedPrecondition` `-32007`. The full table is in
[daemon api.md](../daemon/api.md) §1 "Error classes on MCP".

## See Also

- [api.md](api.md) — every SDN operation on every transport
