# SDN — API

> **Status: NORMATIVE** · Scope: SDN, overlay and switch routes on every transport · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> One row per capability across all six transports. A transport that does not
> carry a capability is written "none", never omitted.

---

## 1. The six transports

`sdk/go/protocol.go` declares six: `ProtocolEmbedded`, `ProtocolUnix`,
`ProtocolGRPC`, `ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`. **Unix is gRPC
over a Unix domain socket**, so gRPC and Unix share a column.
`ServiceRegistry.SDN` and `ServiceRegistry.Overlay`
(`sdk/go/transport/embedded/adapter.go`) carry the services in-process. The
Embedded column says "yes" where the embedded transport's dispatch table
(`sdk/go/transport/embedded/dispatch.go`) has the method.

Three gRPC services are in scope here: `SDNService` (31 RPCs, `sdn.proto`),
`OverlayService` (10 RPCs, `overlay.proto`) and `SwitchService` (5 RPCs,
`switch.proto`), all under `pkg/api/grpc/proto/`. The edge gateway's
`GatewayService` and `ProxyService` are a separate feature:
[`docs/gateway/`](../gateway/).

Two REST servers serve `/api/v1/sdn`: the webservice
(`pkg/webservice/v1/rest/sdn/`) and the daemon's standalone REST server
(`pkg/api/rest/sdn_handlers.go`, `serve --enable-rest`). Both call the same
`SDNService` as gRPC. A REST cell names one server only where the other does not
have the route. [§12](#12-rest-reference) has the bodies, scopes and error
statuses, and [§13](#13-mcp-reference) the MCP arguments.

Where `platformd` listens by default:

| Transport | Default |
|---|---|
| REST | TCP `8443` |
| gRPC | TCP `10443` |
| QUIC | UDP `9444` |
| MCP | `9445` |
| Unix | `/run/platformd.sock` (`--socket-path`) |

The Unix listener reads the caller's kernel peer credentials
(`peercred.NewUnixTransportCredentials`).

---

## 2. Bridges, ports and flows

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Create bridge | `POST /api/v1/sdn/bridges` | `CreateBridge` | `OpSDNCreateBridge` (`0xB0`) | `sdn_create_bridge` | yes |
| List bridges | `GET /api/v1/sdn/bridges` | `ListBridges` | `OpSDNListBridges` (`0x4B`) | `sdn_list_bridges` | yes |
| Get bridge | `GET /api/v1/sdn/bridges/{name}` | `GetBridge` | `OpSDNGetBridge` (`0x4A`) | no tool of its own; the SDK filters `sdn_list_bridges` on the bridge's UUID or name | yes |
| Delete bridge | `DELETE /api/v1/sdn/bridges/{name}` (`?force=true`) | `DeleteBridge` | `OpSDNDeleteBridge` (`0xB1`) | `sdn_delete_bridge` | yes |
| Add port | `POST /api/v1/sdn/bridges/{name}/ports` | `AddPort` | `OpSDNCreatePort` (`0xB2`) | `sdn_add_port` | yes |
| List ports | `GET /api/v1/sdn/bridges/{name}/ports` | `ListPorts` | `OpSDNListPorts` (`0x42`) | none | yes |
| Get port | `GET /api/v1/sdn/bridges/{name}/ports/{port}/state` | `GetPort` | `OpSDNGetPort` (`0x4F`); admin state alone: `OpSDNGetPortState` (`0x40`) | `sdn_get_port_state` | yes |
| Set port state | `PUT /api/v1/sdn/bridges/{name}/ports/{port}/state` | `SetPortState` | `OpSDNSetPortState` (`0x41`) | `sdn_set_port_state` | yes |
| Delete port | `DELETE /api/v1/sdn/bridges/{name}/ports/{port}` | `DeletePort` | `OpSDNDeletePort` (`0xB3`) | `sdn_delete_port` | yes |
| Port statistics | `GET /api/v1/sdn/bridges/{name}/ports/{port}/stats` | `GetPortStats` | none | `sdn_get_port_stats` | yes |
| Add flow | `POST /api/v1/sdn/flows`; webservice also `POST /api/v1/sdn/bridges/{name}/flows` | `AddFlow` | `OpSDNAddFlow` (`0x44`) | `sdn_add_flow` | yes |
| List flows | `GET /api/v1/sdn/flows`, `GET /api/v1/sdn/bridges/{name}/flows` | `ListFlows` | `OpSDNListFlows` (`0x46`) | `sdn_list_flows` | yes |
| Delete flow | `DELETE /api/v1/sdn/flows` | `DeleteFlow` | `OpSDNDeleteFlow` (`0x45`) | `sdn_delete_flow` | yes |
| Flush flows | none | `FlushFlows` | none | `sdn_flush_flows` | yes |
| Flow statistics | none | `GetFlowStats` | `OpSDNGetFlow` (`0x43`), for one flow ID | `sdn_get_flow_stats` | yes |
| Stream flow logs | none | `StreamFlowLogs` (server stream) | none | none | none |
| SDN metrics | none | none | `OpSDNGetMetrics` (`0x4C`) | none | none |

`DELETE /api/v1/sdn/flows` takes its selector (`bridgeId`, `flowId`) in the
body, which is why it is not a path-parameter route.

`StreamFlowLogs` reads the bridge's flows once a second and sends one entry per
flow; `flow_id` is the ID `ListFlows` gives the flow. It serves every bridge the
switch has, also one the daemon did not create. When the switch cannot be read,
the stream ends with the error: `Unavailable` when the switch is not reachable,
`Internal` otherwise.

**Create bridge takes the fail mode in `config.options["fail_mode"]`:** `secure`,
`standalone` or empty. Any other value is refused (`InvalidArgument`). The bridge
and its fail mode are written in one OVSDB transaction.

**Add port maps the port type to an Open vSwitch interface type.**
`PORT_TYPE_INTERNAL` becomes `internal`, `PORT_TYPE_VXLAN` `vxlan` and
`PORT_TYPE_GRE` `gre`. Every other type attaches the existing kernel device of
the port's name; for `PORT_TYPE_TAP` the device is created first.

**A port's `status` is the admin state of its interface.** `up` is
`PORT_STATUS_UP` and `down` is `PORT_STATUS_DOWN`. A state that Open vSwitch has
not recorded, or a port without an interface of its own name (a bond), is
`PORT_STATUS_UNSPECIFIED`. A failed read is `Internal`.

**Delete port knows only the ports this daemon process added.** `DeletePort`
answers `NotFound` for a port that was added outside the API or before the daemon
last started, even when `ListPorts` shows it. Remove such a port with
`ovs-vsctl del-port`.

**A bridge that still has ports is deleted only with `force`.** Without it the
delete is refused (`FailedPrecondition` / `409`).

**The REST routes speak the proto wire shape.** Each bridge, port, flow, policy
and VLAN route decodes its `SDNService` method's request message from the body,
fills in what the path and query name, calls `SDNService` and answers its
response message, both as protojson (lowerCamelCase fields, enum names, 64-bit
integers as strings, bytes as base64). The webservice puts the message in the
platform envelope's `payload`; the daemon sends it bare. The REST handlers hold
no SDN logic of their own. The zone routes (§5) use a REST document instead.

**A flow's ID is its cookie, on every transport.** Adding a flow stamps it with
a fresh cookie under the `0xA9F1` owner prefix and returns `flow-0x<cookie>`;
listing reports the same ID; delete and flow stats act on the flow carrying that
cookie (`ovs.ParseFlowID`, `ovs.FlowID`). When several flows share a cookie, flow
stats refuses the request (`FailedPrecondition`), and a delete removes all of them.
`StreamFlowLogs` reports the bare cookie (`0x<cookie>`), without the `flow-`
prefix. Anything else is refused as an invalid flow ID (`400` /
`InvalidArgument`). A flow that a policy installed cannot be deleted on its own
(`FailedPrecondition` / `409`).

**Set port state applies ingress policing and egress shaping, on every
transport.** All of them, and the CLI's `--ingress-rate`, `--ingress-burst`,
`--egress-rate` and `--egress-burst`, go through `SDNService.SetPortState`,
which writes both rates in one transaction (`ovs.Client.SetPortRates`): before
the state of a port going up, after the state of a port going down.

- `ingress_rate` (bps) and `ingress_burst` (bits) set the interface's Open
  vSwitch ingress policing. A zero rate leaves
  it unchanged. Each must be 0 or a whole multiple of 1000, and a burst needs a
  rate; otherwise the request is refused before anything changes (`400` /
  `InvalidArgument`, `ovs.ErrInvalidPolicing`).
- `egress_rate` (bps) and `egress_burst` (bits) set the port's egress
  shaping: a `linux-htb` QoS whose queue 0 carries the
  rate and burst. A zero rate leaves it unchanged; a burst without a rate is
  refused before anything changes (`400` / `InvalidArgument`,
  `ovs.ErrInvalidShaping`).

An authenticated caller outside the system tenant is refused
(`PermissionDenied` / `403`).

### 2.1 What the SDK's transports map

The SDK does not map every method on QUIC and MCP. A method it does not map
answers `Unimplemented` and sends nothing.

- **QUIC** maps `CreateBridge`, `DeleteBridge`, `GetBridge`, `ListBridges`,
  `AddPort`, `DeletePort`, `GetPort`, `ListPorts`, `SetPortState`, `AddFlow`,
  `DeleteFlow`, `ListFlows` and `GetNetworkTopology`. The other opcodes in this document are for a
  client that speaks the QUIC protocol itself.
- **MCP** (`sdk/go/transport/mcp/sdn.go`, `sdn_policy.go`, `sdn_zone.go`) maps
  24 methods. It does not map `ListPorts`, `GetFlowStats`, `StreamFlowLogs`,
  `CreatePolicy`, `DeletePolicy`, `AuthenticatePort` or `RevokePortAuth`.

The SDK's MCP transport builds each tool's own arguments: `bridge_name`,
`port_name` and `state` for the port tools, the four rates as decimal strings,
`port_type` as the short type name (`internal`, `tap`, …), the REST policy
document for the policy tools and the zone fields for the zone tools.
`sdn_set_port_state` answers with the refreshed port. `sdn_add_port` refuses a
`port_type` it does not know. `AddFlow` sends the whole `FlowConfig` under its
proto field names, which `sdn_add_flow` decodes as strictly as gRPC does.
`GetNetworkTopology` sends the gRPC request and reads the gRPC response, both in
protojson form.

A request field the tool cannot carry is refused before the call
(`InvalidArgument`, `ErrFieldNotSupported` naming the field), never dropped. On
MCP, `CreateBridge` takes only the name and type `ovs`, `DeleteBridge` no
`force`, `AddPort` no VLAN, trunk, MAC, MTU, promiscuous flag, options or zone,
`CreateVLAN` no ports, `FlushFlows` no table, and the list calls no selector or
pagination; `GetNetworkTopology` carries its pagination. Labels pass, since the daemon ignores them on every transport.

The SDK's REST transport (`sdk/go/transport/rest/sdn.go`) puts every bridge and
port ID in the path and refuses an empty one before the call
(`InvalidArgument`).

### Network topology

One read call answers how the network is built: each host's bridges, the ports
of each bridge, and the links between bridges and between hosts. It works in a
cluster and on a single host, and asking any host of a cluster gives the whole
network.

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Get network topology | `GET /api/v1/sdn/topology` | `GetNetworkTopology` | `OpSDNGetTopology` (`0x6A`) | `sdn_get_topology` | yes |

**Arguments.** `pagination` only, and all of it is optional. A page holds hosts:

| Field | Meaning |
|---|---|
| `page` | From 1; 0 is the first page. A page past the end has no hosts |
| `page_size` | Hosts on a page; 0 gives every host |
| `sort_by` | `id` or `name`; any other value is `InvalidArgument`. Without it the hosts are in ascending order of their id |
| `ascending` | Read when `sort_by` is set; false is descending |

**Answer.** `topology` has `hosts`, `links` and `pagination`. The links are those
with an end on a host of the page.

| Message | Fields |
|---|---|
| Host | `id` (the cluster node id, or the host's name when it is in no cluster), `name`, `state` (answering or not answering), `read_at` (when its switch was read), `bridges` |
| Bridge | `id`, `name`, `ports`, `port_count`, `flow_count` |
| Port | `id`, `name`, `type` (the Open vSwitch interface type, or `bond`), `status`, `vlan` (0 for none), and what is behind it: `instance_id`, `instance_kind` (`vm`, `container` or `device`) and `tenant_id`, read from the port's `external_ids` and empty when it has none |
| Link | `kind` (patch pair, tunnel port of the switch, or tunnel of the platform's overlay), `segment` (VNI or key, 0 for none), `state`, and the ends `a` and `b`, each with `host_id`, `bridge`, `port` and `address` |

A link is up, down (one of its ends is down), open (only one end is known) or
unspecified (the switch does not tell). `a` is always a known end. On an open
link `b` holds only what `a` says of it: the peer a patch port names, or a
tunnel's far address.

**Hosts that do not answer.** The host that is asked reads its own switch during
the call. Every other member of the cluster keeps a record of its part, written
when it changes and at least every 30 seconds, and the answer is put together
from those records. A member whose record is absent or more than 90 seconds old
is listed as not answering, with what its last record had.

**Permission.** The call needs `sdn:read` on every transport. What it answers
depends on the caller's tenant (`topology.Filter` in `pkg/sdn/topology`):

- A caller of the system tenant gets the network of every tenant. For a client
  certificate, the certificate's stored user must have `sdn:read`.
- The host's own operator on the Unix socket (root, or the user platformd runs
  as) gets the network of every tenant.
- A caller of another tenant gets only the ports that carry its tenant id, the
  bridges those ports are on, without `port_count` and `flow_count`, and the
  hosts of those bridges, without `name`. It gets a link only when each known end
  is one of its own ports, and without the `address` of the ends. A host with
  none of its ports is left out.

**Errors.** `Unavailable` when Open vSwitch is not configured or not reachable on
the asked host, or when that host cannot read the cluster's members or their
records.

The REST parameters and an example answer are in
[§12.3](#123-request-and-response-messages), and the MCP arguments in
[§13](#13-mcp-reference).

---

## 3. VLANs

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Create VLAN | `POST /api/v1/sdn/vlans`; webservice also `POST /api/v1/sdn/bridges/{bridge_id}/vlans` | `CreateVLAN` | `OpSDNSetVLAN` (`0x4D`), for one port | `sdn_create_vlan` | yes |
| List VLANs | `GET /api/v1/sdn/vlans?bridge_id=`; webservice also `GET /api/v1/sdn/bridges/{bridge_id}/vlans` | `ListVLANs` | none; `OpSDNGetVLAN` (`0x4E`) answers the VLAN of one port | `sdn_list_vlans` | yes |
| Delete VLAN | `DELETE /api/v1/sdn/vlans/{vlan_id}?bridge_id=` | `DeleteVLAN` | none | `sdn_delete_vlan` | yes |

`OpSDNSetVLAN` takes a port name and a VLAN ID, and creates that VLAN with that
one port on the port's bridge.

A VLAN created on one transport is listed and deleted on the others, and all of
them enforce the same rules: `vlan_id` 1–4095 and `bridge_id` required (`400`),
unknown bridge, VLAN or port (`404`), a VLAN ID already on the bridge (`409`), a
port that refuses the tag (`500`), a switch that is not reachable (`503`). When
one port cannot be tagged, no VLAN is created and the ports before it get back
the tag they had; the error names a port that could not be put back.

The webservice names the bridge `{name}` in its port and flow routes and
`{bridge_id}` in its VLAN routes. It is the same identifier.

---

## 4. Port authentication and policy

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Authenticate port | `POST /api/v1/sdn/bridges/{name}/ports/{port}/auth` (refused, `409`) | `AuthenticatePort` (refused) | none | `sdn_authenticate_port` (refused) | refused |
| Revoke port auth | `DELETE /api/v1/sdn/bridges/{name}/ports/{port}/auth` (refused, `409`) | `RevokePortAuth` (refused) | none | `sdn_revoke_port_auth` (refused) | refused |
| Apply policy | `POST /api/v1/sdn/policies` | `ApplyPolicy` | `OpSDNApplyPolicy` (`0x47`) | `sdn_apply_policy` | none |
| Create policy | `POST /api/v1/sdn/policies/create` | `CreatePolicy` | none | none | none |
| List policies | `GET /api/v1/sdn/policies` (`?type=`, `?target_id=`) | `ListPolicies` | `OpSDNListPolicies` (`0x49`) | `sdn_list_policies` | none |
| Get policy | `GET /api/v1/sdn/policies/{id}` | `GetPolicy` | `OpSDNGetPolicy` (`0x48`) | `sdn_get_policy` | none |
| Delete policy | `DELETE /api/v1/sdn/policies/{id}` (`?match=id`) | `DeletePolicy` | `OpSDNDeletePolicy` (`0xB4`) | `sdn_delete_policy` | none |

**Apply replaces, create does not.** `ApplyPolicy` with the ID of a stored
policy replaces it. `CreatePolicy` with an ID that is taken is refused
(`AlreadyExists` / `409`) before anything on the switch changes. Both give a
policy without an ID the ID `policy-<uuid>`.

A policy applied on one transport is read, listed and deleted on the others
under the same rules:

- a name is required, and an unknown `type` or rule `action` is refused (`400` /
  `InvalidArgument`);
- a target must be of type `bridge`; any other type is refused (`400` /
  `InvalidArgument`);
- a rule is installed at its own priority, or at the policy's when the rule's is
  0. The priority must be in 0–65535 (`400` / `InvalidArgument`);
- a second policy with the same name conflicts (`409` / `AlreadyExists`), and
  so does a flow whose place on the switch (bridge, table, priority, match)
  another policy or a flow added by hand already holds (`409` /
  `FailedPrecondition`); nothing on the switch changes in either case;
- a target bridge that does not exist is `404` / `NotFound`;
- a failed install is rolled back, also when the caller has gone, and answers
  `500` / `Internal`. If the rollback fails too, the policy is kept with status
  `error`: delete it or apply it again. A `500` after the flows were installed
  (the replaced flows could not be removed, or the record could not be saved)
  leaves the new flows in place;
- a caller without the `sdn:*` scope the call needs is refused (`403` /
  `PermissionDenied`).

Get and delete take the policy's ID or its name; an unknown one is `404` /
`NotFound`. `DELETE ...?match=id` matches the ID only.

`sdn_apply_policy` and `OpSDNApplyPolicy` take the REST policy document
(`rest.CreatePolicyRequest`) and answer it (`rest.PolicyResponse`). The document
has no `labels`: the gRPC `Policy` has no such field.

On QUIC the SDN requests and responses are msgpack, keyed by Go field name
(`Name`, `DestinationPort`), not by the JSON names of the REST document:

| Opcode | Request | Response |
|---|---|---|
| `OpSDNApplyPolicy` (`0x47`) | `CreatePolicyRequest` | `PolicyResponse` |
| `OpSDNGetPolicy` (`0x48`) | `PolicyID` | `PolicyResponse` |
| `OpSDNListPolicies` (`0x49`) | `Type`, `TargetID`; an empty field does not filter | `SDNPolicyListResponse` |
| `OpSDNDeletePolicy` (`0xB4`) | `PolicyID` | `SDNActionResponse` |

**The request is defined for certificates, not EAP/RADIUS.** `AuthenticatePort`
takes a device certificate (`certificate`, PEM or DER, and its `format`); there
is no RADIUS exchange behind it.

**Port authentication is refused on every transport, because the switch does
not enforce it.** `SDNService.AuthenticatePort` and `RevokePortAuth` return
`policy.ErrPortAuthNotEnforced` (`pkg/sdn/policy/errors.go`), class
`FailedPrecondition`, before reading the request, and record nothing. Two pieces
are missing before the policy engine (`pkg/sdn/policy.Engine`) can enforce it:

- **The engine is not reachable from the API's SDN service.** The daemon builds
  it for quarantine and enrollment only (`initSDNPolicy`,
  `pkg/daemon/commands/quarantine_init.go`).
- **No certificate validator checks the platform anchor or the IDevID.**
  `DefaultCertificateValidator` checks a chain to the roots it is given, but
  nothing hands it the platform anchor (`pkg/trust`), and it does not check that
  the certificate is an IDevID.

What each transport answers:

| Transport | Answer |
|---|---|
| gRPC, Unix, Embedded | `FailedPrecondition` |
| REST | `409` with the message; the SDK's REST transport reads it as `AlreadyExists` on the `POST` and as `FailedPrecondition` on the `DELETE` |
| MCP tools | JSON-RPC error with the `FailedPrecondition` code, for a caller holding `sdn:write`; without it, `PermissionDenied` |
| QUIC | no opcode; the SDK answers `Unimplemented` |

---

## 5. Network zones

The zone operations manage the **underlay zones** of the
[reference network](../architecture/reference-network.md): the nine built-in
zones at offsets x00–x08 (policy tunable, numbering fixed) and owner-defined
zones at offsets 9–99. Overlays (`platform`, `tenant`, `public`) are not zones
and cannot be created here.

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Create owner-defined zone | `POST /api/v1/sdn/zones` | `CreateNetworkZone` | gateway category (`0x2F`), sub-opcode `0x11` | `gateway_zone_create` | yes |
| Tune / replace zone | `PUT /api/v1/sdn/zones/{name}` | `UpdateNetworkZone` | sub-opcode `0x12` | `gateway_zone_update` | yes |
| Delete zone (omit optional built-in) | `DELETE /api/v1/sdn/zones/{name}` | `DeleteNetworkZone` | sub-opcode `0x13` | `gateway_zone_delete` | yes |
| List zones with numbering | `GET /api/v1/sdn/zones` (`?lifecycle_role=`) | `ListNetworkZones` | sub-opcode `0x10` | `gateway_zone_list` | yes |

Every zone record carries `name`, `offset`, `port_classes`,
`internet_ingress`, `isolate_from`, `allow_to` (`{zone, services}`),
`services`, `isolate`, `oob`, `lifecycle_role`, `privileged_access`
(`{reason, approved_by}`), `restart_required` and the timestamps. When the
node has an `sdn.environment`, it also carries the zone's derived
`numbering` (`vlan`, `subnet4`, `subnet6`, `gateway`).

Every mutation re-resolves the zone set onto the built-ins and re-runs zone
and numbering validation; a refused mutation changes nothing. The rules a
mutation must satisfy:

- a built-in keeps its offset, port classes, lifecycle role and OOB flag;
- an owner-defined zone takes a unique offset in 9–99 and joins the
  `gateway` and/or `hypervisor` port class;
- `platform`, `tenant`, `public` and `trusted` are reserved names;
- an `allow_to` path into `control-plane` or `management` beyond the
  reference defaults needs `privileged_access` with `reason` and
  `approved_by`; the service writes an audit record (`audit=true`,
  compliance `AU-2,AC-4`) for it;
- `fabric`, `provisioning`, `quarantine` and `control-plane` cannot be
  deleted; deleting another built-in omits it.

Every accepted mutation returns `restart_required: true`: the network plan
and the flow matrix are derived at daemon startup.

Networks are zones: netplan derives exactly one network per zone.

The zone REST routes are served by the webservice
(`pkg/webservice/v1/rest/sdn/zones.go`, delegating to the in-process
`SDNServiceServer`) and wrap the zone objects in the standard platform
response envelope (`{code, error, success, payload}`). The daemon's
standalone REST stack (`pkg/api/rest/sdn_handlers.go`) serves the same paths
and the same object shape (`pkg/sdn/gateway.ZoneView`) bare, without the
envelope, when `EnableREST` is set. The QUIC zone operations are
sub-opcodes multiplexed under the **gateway category opcode `0x2F`**, not
first-class opcodes — see §8.

The MCP zone tools hold the offset in a byte and take no `omit`, so the
SDK refuses an offset above 255 (`ErrValueOutOfRange`) and an omit
(`ErrFieldNotSupported`) with `InvalidArgument` instead of sending them.

---

## 6. VXLAN/EVPN overlay

REST base path `/api/v1/overlay` (`pkg/webservice/v1/rest/overlay/router.go`);
gRPC `OverlayService`. QUIC overlay operations are sub-opcodes under the
**overlay category opcode `0x2E`**.

| Capability | REST | gRPC / Unix | QUIC (under `0x2E`) | MCP | Embedded |
|---|---|---|---|---|---|
| Overlay status | `GET /api/v1/overlay/status` | `GetOverlayStatus` | `OpOverlayStatus` (`0x01`) | `overlay_status` | yes |
| List VTEPs | `GET /api/v1/overlay/vteps` | `ListVTEPs` | `OpOverlayListVTEPs` (`0x02`) | `overlay_vtep_list` | yes |
| Get VTEP | `GET /api/v1/overlay/vteps/{nodeId}` | `GetVTEP` | `OpOverlayGetVTEP` (`0x03`) | `overlay_vtep_get` | yes |
| List VNIs | `GET /api/v1/overlay/vnis` | `ListVNIs` | `OpOverlayListVNIs` (`0x04`) | `overlay_vni_list` | yes |
| Create VNI | `POST /api/v1/overlay/vnis` | `CreateVNI` | `OpOverlayCreateVNI` (`0x05`) | `overlay_vni_create` | yes |
| Delete VNI | `DELETE /api/v1/overlay/vnis/{vni}` | `DeleteVNI` | `OpOverlayDeleteVNI` (`0x06`) | `overlay_vni_delete` | yes |
| List tunnels | `GET /api/v1/overlay/tunnels` | `ListTunnels` | `OpOverlayListTunns` (`0x07`) | `overlay_tunnel_list` | yes |
| Tunnel statistics | `GET /api/v1/overlay/tunnels/stats` | `GetTunnelStats` | `OpOverlayTunnelStats` (`0x0A`) | `overlay_tunnel_stats` | yes |
| List remote MACs | `GET /api/v1/overlay/macs` | `ListRemoteMACs` | `OpOverlayListMACs` (`0x08`) | `overlay_mac_list` | yes |
| Forget MAC | `DELETE /api/v1/overlay/macs?mac=<mac>&vni=<vni>` | `ForgetMAC` | `OpOverlayForgetMAC` (`0x09`) | `overlay_mac_forget` | yes |

The overlay is served on every transport: every capability is present on all
six, each answering from the one overlay controller. The routes above are the
webservice's. The daemon's standalone REST server has its overlay routes under
`/api/v1/sdn/overlay`; see
[REST reference](overlay/api.md#rest-reference). They differ in two points:
Forget MAC takes the MAC in the path
(`DELETE /api/v1/sdn/overlay/macs/{mac}?vni=<vni>`), and there is no route for
tunnel statistics (`pkg/api/rest/overlay_handlers.go`).

`{vni:[0-9]+}` is numerically constrained in the route; a non-numeric VNI 404s
rather than reaching the handler.

On the webservice, Forget MAC reads the MAC and VNI from the query only; a `DELETE` body is
ignored. A missing MAC, a zero VNI or a malformed MAC is refused with 400 and
the same reason gRPC returns.

---

## 7. Physical switches

REST base path `/api/v1/switches`
(`pkg/webservice/v1/rest/switch/router.go`); gRPC `SwitchService`.

QUIC reaches the switch service through the **switch category opcode `0xCC`**,
whose five sub-opcodes are declared in `sdk/go/wire/quicwire/switch_opcodes.go` and
routed by `pkg/api/daemon/quic_switch.go::switchQUICHandlers` to the
`SwitchService` servicer gRPC serves.

| Capability | REST | gRPC / Unix | QUIC (under `0xCC`) | MCP | Embedded |
|---|---|---|---|---|---|
| List switch ports | `GET /api/v1/switches/{switch}/ports` | `ListPorts` | `SwitchSubListPorts` (`0x01`) | `switch_list_ports` | `ServiceRegistry.Switch` |
| Get port status | `GET /api/v1/switches/{switch}/ports/{port}` | `GetPortStatus` | `SwitchSubGetPortStatus` (`0x02`) | `switch_port_status` | `ServiceRegistry.Switch` |
| Set port VLAN | `POST /api/v1/switches/{switch}/ports/{port}/vlan` | `SetPortVLAN` | `SwitchSubSetPortVLAN` (`0x03`) | `switch_set_vlan` | `ServiceRegistry.Switch` |
| Enable port | `POST /api/v1/switches/{switch}/ports/{port}/enable` | `EnablePort` | `SwitchSubEnablePort` (`0x04`) | `switch_enable_port` | `ServiceRegistry.Switch` |
| Disable port | `POST /api/v1/switches/{switch}/ports/{port}/disable` | `DisablePort` | `SwitchSubDisablePort` (`0x05`) | `switch_disable_port` | `ServiceRegistry.Switch` |

Sub-opcode names use the `SwitchSub*` prefix rather than `Op*`, because they are
not top-level opcodes. Do not send them at top level — `0x01` at top level is
`OpLiveness`.

The MCP tools and the embedded transport's `ServiceRegistry.Switch`
(`sdk/go/transport/embedded/adapter.go`, `registerSwitchHandlers` in
`dispatch.go`) both call the daemon's `SwitchGRPCService`, the servicer gRPC
serves. The SDK reaches every column through `Client.Switch()`; the
per-transport mapping files are listed in [`docs/sdk/api.md`](../sdk/api.md)
§1, and the switch surface itself in [`docs/switch/api.md`](../switch/api.md).

---

## 8. QUIC category opcodes — read before writing a QUIC client

The QUIC protocol is a **flat byte opcode with a two-level extension**: certain
opcodes are *category* opcodes whose sub-opcode comes from the payload, and the
daemon routes them to a dedicated handler
(`pkg/api/daemon/quic_service.go`). Those this document uses:

| Category opcode | Routes to |
|---|---|
| `0x2E` (`OpOverlayCategory`) | Overlay handler (§6) |
| `0x2F` (`OpGatewayCategory`) | Gateway handler, zones included (§5); sub-opcodes `0x20`–`0x2D` are further routed to the **proxy** handler |
| `0x3F` (`OpIPAMCategory`) | IPAM handler ([IPAM over QUIC](ipam/api-reference.md#quic)) |
| `0xCC` (`OpSwitchCategory`) | Switch; sub-opcodes `0x01`–`0x05`, one per `SwitchService` RPC (§7) |

**This is why opcode values collide.** `OpOverlayStatus`, `OpGatewayStatus` and
`OpLiveness` are all `0x01`, but the first two are *sub*-opcodes inside their
category and the third is a top-level opcode. A client that sends `0x01` at top
level gets a liveness check, not overlay status. The
category is what keeps equal values apart.

`0x40`–`0x4F`, `0x6A` and `0xB0`–`0xB4` are top-level SDN opcodes with no category
indirection.

---

## 9. Authorization

Platform tokens carry an `scp` claim as `"<resource>:<action>"`. The gRPC scope
catalog (`pkg/api/grpc/method_permissions.go`) is **default-deny**: a method
absent from it is refused with `PermissionDenied`.

**`SDNService` and `OverlayService` are fully scoped** under resource `sdn`,
actions `read`, `write`, `delete`. `SwitchService` is scoped under its own
resource, `switch` ([`docs/switch/api.md`](../switch/api.md) §7). On MCP, every `sdn_*` and `overlay_*`
tool carries the `sdn:*` permission of its gRPC twin, and every `switch_*` tool
a `switch:*` one (`pkg/api/mcp/tool_permissions.go`). The port-auth tools take
`sdn:write` and then refuse with `FailedPrecondition` (§4). QUIC classifies
every operation in `pkg/api/quic/opcode_permissions.go`: overlay
sub-opcodes need `sdn:*` and switch sub-opcodes `switch:read` / `switch:write`.

### REST

On the webservice, every `/api/v1/sdn` route, read or write, requires an
authenticated caller holding `admin`, except `GET /api/v1/sdn/topology`: it needs
the scope `sdn:read` and no role. On the daemon's standalone REST server
each route needs the `sdn:*` scope of its gRPC method (`sdnRouteScope`).

Flow rules **are** the network policy this platform enforces. An anonymous
caller able to add one could route around every other control on the node. See
[`docs/auth/architecture.md`](../auth/architecture.md) §6c.

---

## 10. Status and error mapping

| QUIC byte | Name | REST | SDN cause |
|---|---|---|---|
| `0x00` | `StatusOK` | 200 | — |
| `0x01` | `StatusInvalidRequest` | 400 | Malformed bridge, port, flow or VLAN spec |
| `0x02` | `StatusNotFound` | 404 | Unknown bridge, port, VLAN, zone or policy (`ErrGatewayZoneNotFound`) |
| `0x03` | `StatusUnauthorized` | 401 | Token invalid |
| `0x04` | `StatusInternalError` | 500 | OVS/OVSDB or netlink failure |
| `0x06` | `StatusAlreadyExists` | 409 | A policy name or VLAN ID in use; a zone that exists (`ErrGatewayZoneAlreadyExists`) |
| `0x07` | `StatusPermissionDenied` | 403 | Missing `sdn:*` scope |
| `0x09` | `StatusInvalidArgument` | 400 | An invalid field value; a zone mutation that fails zone or numbering validation (`ErrGatewayZoneInvalid`) |
| `0x0A` | `StatusUnavailable` | 503 | SDN subsystem not wired into the daemon |

On QUIC, only the policy opcodes, `OpSDNSetPortState` and `OpSDNGetTopology` keep the service's own
error class. The other top-level SDN opcodes check that the required fields are
present (`StatusInvalidArgument`) and then answer `StatusInternalError` for any
refusal by the service, or `StatusNotFound` where the opcode reads one bridge or
port. A flow or VLAN refused for a conflict or an invalid value is therefore
`0x04` on QUIC, with the reason in the message.

Configuration errors are found when the daemon starts, not per request. An IPAM
backend `platformd` does not build (`ErrIPAMBackendUnknown`) stops the start. Any
other SDN configuration error (`ErrInvalidTCPolicy`, `ErrDPDKRequiresNetdev`, …)
is logged as `SDN initialization deferred`, and the daemon starts without its SDN
setup (`pkg/app/sdn.go`).

---

## 11. Versioning

REST under `/api/v1`; gRPC package `platform.v1`. Nothing in the SDN, overlay
or switch surface is deprecated.

---

## 12. REST reference

Base URL: `https://localhost:8443/api/v1/sdn`. The routes are in §2–§5; this
section has the bodies, the scopes and the error statuses.

### 12.1 The two REST stacks

| Property | Webservice | Daemon only (`serve --enable-rest`) |
|---|---|---|
| Handlers | `pkg/webservice/v1/rest/sdn/` | `pkg/api/rest/sdn_handlers.go` |
| Authentication | platform session, `admin` role on every route but `GET /topology`, which needs the scope `sdn:read` (`pkg/webservice/v1/router.go`) | mTLS, then the REST scope guard: a `Bearer` platform token or the operator certificate, holding the route's `sdn` scope |
| Response body | the platform envelope (`{code, error, success, payload}`) with the response message as `payload` | the response message itself |
| Unknown body fields and query parameters | ignored, but an unknown query parameter of `GET /topology` is `400` | `400` |

The overlay has the same split: see [REST reference](overlay/api.md#rest-reference).

The daemon's scope is the one the gRPC catalog gives the route's `SDNService`
method. No credential answers `401`; a credential without the scope answers
`403`.

| Routes | Scope |
|---|---|
| every `GET` | `sdn:read` |
| every `POST` and `PUT`, and `DELETE /bridges/{bridge_id}/ports/{port_id}/auth` | `sdn:write` |
| every other `DELETE` | `sdn:delete` |

### 12.2 Wire shape

- snake_case field names are read as well as lowerCamelCase ones. A body that is
  not JSON or carries a wrong type is `400`, and the service is not called.
- Path and query values fill the request fields of the same name (`bridge_id`,
  `port_id`, `vlan_id`, `policy_id`) and override the body's.
- On the daemon a dotted query name reaches into a message field, and a label
  key follows the map name: a list request pages and selects with
  `pagination.page`, `pagination.pageSize` and `selector.matchLabels.<key>`. The
  JavaScript SDK sends exactly these.
- The Go SDK's REST transport works against either stack.
- A success is `200`, except `POST /zones` and `POST /policies/create`, which
  answer `201` on both stacks, and `POST /policies`, which answers `201` on the
  webservice.

### 12.3 Request and response messages

A `GET` list body is optional, and so is the topology's. The other `GET` and `DELETE` routes without a
request message here take none.

| Capability | Request body | Response |
|---|---|---|
| Create bridge | `CreateBridgeRequest` | `CreateBridgeResponse` |
| List bridges | `ListBridgesRequest` | `ListBridgesResponse` |
| Get bridge | — | `GetBridgeResponse` |
| Delete bridge | — | `DeleteBridgeResponse` |
| Add port | `AddPortRequest` | `AddPortResponse` |
| List ports | `ListPortsRequest` | `ListPortsResponse` |
| Get port | — | `GetPortResponse` |
| Set port state | `SetPortStateRequest` | `SetPortStateResponse` |
| Delete port | — | `DeletePortResponse` |
| Port statistics | — | `GetPortStatsResponse` |
| Authenticate port | `AuthenticatePortRequest` | refused (§4) |
| Revoke port auth | — | refused (§4) |
| Add flow | `AddFlowRequest` | `AddFlowResponse` |
| List flows | `ListFlowsRequest` | `ListFlowsResponse` |
| Delete flow | `DeleteFlowRequest` | `DeleteFlowResponse` |
| Create VLAN | `CreateVLANRequest` | `CreateVLANResponse` |
| List VLANs | `ListVLANsRequest` | `ListVLANsResponse` |
| Delete VLAN | — | `DeleteVLANResponse` |
| Get network topology | `GetNetworkTopologyRequest` | `GetNetworkTopologyResponse` |
| Apply policy | `ApplyPolicyRequest` | `ApplyPolicyResponse` |
| Create policy | `CreatePolicyRequest` | `CreatePolicyResponse` |
| List policies | `ListPoliciesRequest` | `ListPoliciesResponse` |
| Get policy | — | `GetPolicyResponse` |
| Delete policy | — | `DeletePolicyResponse` |

A flow or VLAN created through the webservice's `/bridges/{name}/flows` or
`/bridges/{bridge_id}/vlans` must still carry its `config`. The path fills in the
config's bridge, never the rest of the request.

**Bridges.** `config` carries `name` (required), `type`, `stpEnabled`, `mtu`,
`controllers`, `options` and `labels`. The fail mode is written in the
transaction that creates the bridge, so a `secure` bridge never runs as a
standalone learning switch. A bridge is addressed by name or UUID.

**Ports.** `config` carries `name` (required) and an optional `type`, written in
the transaction that creates the port. `PORT_TYPE_UNSPECIFIED` attaches the
existing kernel device of the port's name; a type Open vSwitch does not implement
adds nothing. The state and stats routes read the port's Open vSwitch interface
row.

**Port state.** The body carries `adminState` (`up` or `down`), `ingressRate`,
`ingressBurst`, `egressRate` and `egressBurst`; §2 has their rules. In addition:

- An unknown port is `404`, and is checked before the admin state. So is a port
  that disappears before policing or shaping is applied.
- Policing is stored in kbps and kb (`ingress_policing_rate`,
  `ingress_policing_burst`).
- An egress burst of `0` lets Open vSwitch pick it.
- Shaping set by an earlier request is replaced and its rows are deleted. A QoS
  that something else attached is detached and left in the database.

**Flows.** `config` carries `bridgeId`, `table`, `priority`, `match` and
`actions`. Every `match` field and action is written into the Open vSwitch flow
(`pkg/api/daemon/sdn_flow_codec.go`):

- An IP match adds the `dl_type` its address family needs. A TCP or UDP port
  implies its `ipProto`.
- The actions are `OUTPUT` (no port means `NORMAL`), `DROP`, `SET_VLAN`,
  `STRIP_VLAN`, `SET_FIELD`, `GOTO_TABLE` (to a later table only) and
  `CONTROLLER`.
- A flow that Open vSwitch cannot install exactly is `400` and nothing is
  installed: for example `metadata`, a value out of range, TCP and UDP ports
  together, or an unspecified action.
- A listed flow carries its table, priority, match, actions, timeouts and packet,
  byte and duration counters. A match term with no proto field is returned in
  `match.metadata`.

`DELETE /flows` takes `{"bridgeId": ..., "flowId": ...}`.

**VLANs.** `config` carries `vlanId` (1–4095), `bridgeId` (bridge name or ID),
optional `name`, `ports` (tagged with the VLAN) and `labels`. A non-numeric
`vlan_id` is `400`.

**Network topology.** `GET /topology` reads its page from the query, all of it
optional:

- `pagination.page`: from 1
- `pagination.pageSize`: hosts on a page; without it every host is answered
- `pagination.sortBy`: `id` (the default) or `name`
- `pagination.ascending`: `true` or `false`; read when `pagination.sortBy` is
  set, and descending without it

The same fields are read from an optional JSON body
(`{"pagination": {"page": 2, "pageSize": 50}}`) of at most 64 KiB. The query
wins. An answer, shortened to one port and one link (the daemon's body; the
webservice puts it in `payload`):

```json
{
  "topology": {
    "hosts": [
      {
        "id": "1",
        "name": "node-a",
        "state": "TOPOLOGY_HOST_STATE_ANSWERING",
        "readAt": "2026-10-01T00:00:00Z",
        "bridges": [
          {
            "id": "5f1c1f0e-6a0e-4c55-9d0b-0d4f6d1f2a10",
            "name": "br-int",
            "ports": [
              {
                "id": "0b8f8a3c-2f0c-4a53-8a44-6b1c2f5f7e21",
                "name": "vnet0",
                "type": "system",
                "status": "PORT_STATUS_UP",
                "vlan": 120,
                "instanceId": "vm-1",
                "instanceKind": "vm",
                "tenantId": "tenant-a"
              }
            ],
            "portCount": 2,
            "flowCount": 12
          }
        ]
      }
    ],
    "links": [
      {
        "kind": "TOPOLOGY_LINK_KIND_PATCH",
        "segment": 0,
        "state": "TOPOLOGY_LINK_STATE_UP",
        "a": {"hostId": "1", "bridge": "br-fabric", "port": "to-int", "address": ""},
        "b": {"hostId": "1", "bridge": "br-int", "port": "to-fabric", "address": ""}
      }
    ],
    "pagination": {"page": 1, "pageSize": 1, "totalPages": 1, "totalItems": "1"}
  }
}
```

`readAt` is `null` for a host that was never read. `portCount` and `flowCount` are
absent for a caller outside the system tenant. The refusals are `400` (unknown
`sortBy`, malformed query or body), `401`, `403` (no `sdn:read`) and `503` (Open
vSwitch is not configured or not reachable, or the cluster's members or records
cannot be read).

**Policies.** The body carries an optional `policyId` and the `config`: `name`
(required), `description`, `type` (`POLICY_TYPE_ACL`, `POLICY_TYPE_QOS`, …),
`priority`, `enabled`, `rules`, `targets` and `schedule`:

```json
{
  "config": {
    "name": "web",
    "type": "POLICY_TYPE_ACL",
    "priority": 10,
    "enabled": true,
    "rules": [
      {"ruleId": "r1", "priority": 1,
       "match": {"sourceIp": "198.18.0.0/24", "destinationPort": 22, "protocol": "tcp"},
       "action": "POLICY_RULE_ACTION_DENY", "log": true}
    ],
    "targets": [{"type": "POLICY_TARGET_TYPE_BRIDGE", "id": "br0", "direction": "ingress"}]
  }
}
```

The list route's `type` is the short name (`acl`, `qos`, …). A policy ID that
contains `/` is sent percent-encoded (`%2F`). Any `match` value other than `id`
on the delete is `400`.

### 12.4 Zones

The zone routes use a REST document: `pkg/sdn/gateway.ZoneSpec` in requests,
`pkg/sdn/gateway.ZoneView` in responses. §5 has the rules a mutation must
satisfy.

| Field | Type | Notes |
|---|---|---|
| `name` | string | Lowercase DNS label |
| `offset` | integer | 0–8 for the built-ins (fixed); 9–99 for an owner-defined zone |
| `port_classes` | string[] | Fixed for built-ins; `gateway` and/or `hypervisor` for owner-defined zones |
| `internet_ingress` | bool | Accepts inbound internet traffic |
| `isolate_from` | string[] | Zones this zone never sends to |
| `allow_to` | `{zone, services}`[] | Directed paths; empty `services` allows all |
| `services` | string[] | Services permitted inside the zone |
| `isolate` | bool | Deny everything except `allow_to` paths |
| `oob` | bool | Built-in `management` only |
| `lifecycle_role` | string | Built-in `provisioning` and `quarantine` only |
| `privileged_access` | `{reason, approved_by}` | See §5 |
| `numbering` | `{vlan, subnet4, subnet6, gateway}` | Response only; present when the node has an `sdn.environment` |
| `restart_required` | bool | Response only; true after every accepted mutation |
| `created_at`, `updated_at` | RFC 3339 | Response only |

A create request:

```json
{
  "name": "lab",
  "offset": 9,
  "port_classes": ["hypervisor"],
  "isolate": true,
  "allow_to": [{"zone": "control-plane", "services": ["dns"]}],
  "privileged_access": {"reason": "lab resolver", "approved_by": "owner"}
}
```

| Route | Answer | Refusals |
|---|---|---|
| `POST /zones` | `201` and the zone with its response-only fields | `400`: missing name, malformed body, or failed zone or numbering validation (the message names the rule). `409`: the zone exists; the built-ins always do |
| `GET /zones` | `200` and `{"zones": [...], "count": 1, "timestamp": "..."}`, in offset order. `?lifecycle_role=` takes `provisioning` or `quarantine`; empty returns all | |
| `PUT /zones/{name}` | `200` and the zone. The body replaces the zone's policy as a whole | `400`: a changed fixed field of a built-in; on the webservice also a body `name` that differs from the path. `404`: no such zone |
| `DELETE /zones/{name}` | `200` and `{"deleted": true, "restart_required": true}` | `400`: a zone that cannot be deleted |

### 12.5 Error statuses

| Status | gRPC class |
|---|---|
| `400` | `InvalidArgument`; on the webservice also `OutOfRange` |
| `401` | `Unauthenticated` |
| `403` | `PermissionDenied` (missing role or scope) |
| `404` | `NotFound` |
| `409` | `AlreadyExists`, `FailedPrecondition`, `Aborted` |
| `429` | `ResourceExhausted`, on the webservice only |
| `501` | `Unimplemented` |
| `503` | `Unavailable`, or no SDN service |
| `504` | `DeadlineExceeded` |
| `500` | anything else |

The daemon's error body is `{error, code, timestamp}`.

---

## 13. MCP reference

Transport: MCP over stdio or HTTPS, port `9445`. A tool's result is a
`CallToolResult` whose text block holds the tool's JSON output
([daemon API](../daemon/api.md) §1, "MCP tool results").

Each tool declares a JSON schema for its arguments in `pkg/api/mcp/tools.go`. Its
scope is in `pkg/api/mcp/tool_permissions.go` and is the scope of its gRPC twin.
A tool with no mapping is refused before it runs (`AuthErrorToolNotClassified`);
every SDN tool has one. The `get` and `list` tools need `sdn:read`, the `delete`
tools `sdn:delete`, and the others `sdn:write`, `sdn_flush_flows` and
`sdn_revoke_port_auth` included.

Objects are addressed by name: `bridge_name`, `port_name`, `flow_id`, `vlan_id`
and `policy_id`. SDN objects carry no tenant on any transport: every caller
holding the scope sees and changes every bridge's flows and VLANs. Only the
network topology is cut to the caller's tenant (§2, "Network topology").

The tools call the same `SDNService` as gRPC, so they answer what gRPC answers and
fail with its error class: `NotFound` for an unknown bridge, port or VLAN, and
`InvalidArgument` for a missing bridge or a VLAN ID that is no whole number
from 1 to 4095.

| Tool | Arguments and answer |
|---|---|
| `sdn_set_port_state` | `state` (`up` or `down`); optional `ingress_rate` and `egress_rate` in bps, `ingress_burst` and `egress_burst` in bits |
| `sdn_add_flow` | the `FlowConfig` fields, below; answers `{"success": true, "flow": <Flow>}` |
| `sdn_flush_flows` | `bridge_name`; answers `deleted_count` |
| `sdn_get_flow_stats` | `bridge_name`, `flow_id` |
| `sdn_get_topology` | the `GetNetworkTopologyRequest`, below; answers `{"topology": {"hosts": [...], "links": [...], "pagination": {...}}}` |
| `sdn_create_vlan` | answers `{"success": true, "vlan": <VLAN>}` |
| `sdn_apply_policy` | `name` (required), `id`, `description`, `type`, `priority`, `enabled`, `rules`, `targets`, `schedule`; replaces the policy `id` names |
| `sdn_get_policy`, `sdn_delete_policy` | `policy_id`: an ID or a name |
| `sdn_list_policies` | optional `type` and `target_id`; answers `{"policies": [...]}` |

`sdn_add_flow` takes the gRPC `FlowConfig` fields under their proto names:
`table`, `priority`, `match`, `actions`, `idle_timeout`, `hard_timeout` and
`metadata`, with the bridge as `bridge_name`. Enums are given by name
(`FLOW_TABLE_0`, `FLOW_ACTION_OUTPUT`) or number. Decoding is strict: an unknown
field, a wrong type, an unknown enum name, or an argument outside `FlowConfig`
other than `bridge_name` and the token is refused with `InvalidArgument` before
anything reaches the switch.

`sdn_get_topology` takes the gRPC `GetNetworkTopologyRequest` under its proto
field names: an optional `pagination` with `page`, `page_size`, `sort_by` (`id`
or `name`) and `ascending`. The page is of hosts, and without `page_size` the
tool answers every host. The result is the gRPC `GetNetworkTopologyResponse` in
the same form.

The policy tools take and return a flat snake_case document (`id`, `name`,
`type`, `priority`, `status`, `rules`, `targets`, …) with short enum names
(`acl`, `bridge`, `deny`), not the proto JSON shape of the REST routes.

Related tool families: the zone tools (§5), the
[overlay tools](overlay/api.md#mcp-reference), the load balancer
(`gateway_lb_status`, `gateway_lb_vip_add`, `gateway_lb_vip_remove`,
`gateway_lb_vip_get`, `gateway_lb_vip_list`, `gateway_lb_vip_set_backends`) and
performance (`gateway_perf_flows`, `gateway_perf_datapath`,
`gateway_perf_conntrack`).

A failed tool answers a JSON-RPC error whose code is the gRPC error class:

| Class | Code |
|---|---|
| `InvalidArgument` | `-32602` |
| `PermissionDenied` | `-32003` |
| `Unavailable` (no SDN service) | `-32004` |
| `NotFound` | `-32005` |
| `AlreadyExists` | `-32006` |
| `FailedPrecondition` | `-32007` |

The full table is in the [daemon API](../daemon/api.md) §1, "Error classes on
MCP".
