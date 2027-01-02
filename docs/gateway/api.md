# Edge Gateway — API

> **Status: NORMATIVE** · Scope: gateway and proxy routes on every transport · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. The six transports

`sdk/go/protocol.go` declares six: `ProtocolEmbedded`, `ProtocolUnix`,
`ProtocolGRPC`, `ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`. **Unix is gRPC
over a Unix domain socket**, so gRPC and Unix share a column.
`ServiceRegistry.Gateway` and `ServiceRegistry.Proxy` carry both services
in-process.

Two gRPC services: `GatewayService` (29 RPCs, `gateway.proto`) and
`ProxyService` (14 RPCs, `proxy.proto`).

**MCP is served over stdio / HTTPS on port 9445.** The tool definitions are in
`pkg/api/mcp/gateway_tools.go`, with the LB and perf tools registered alongside.

**QUIC reaches both through the gateway category opcode `0x2F`.** Sub-opcodes
`0x20`–`0x2D` under that category are routed to the **proxy** handler; the rest
go to the gateway handler (`pkg/api/daemon/quic_service.go`). IPAM additionally
has its own category opcode `0x3F`. Sub-opcode values collide with top-level
opcodes by design — `0x01` under `0x2F` is `OpGatewayStatus`, while `0x01` at
top level is `OpLiveness`.

---

## 2. Gateway status and mode

REST base path `/api/v1/gateway` (`pkg/webservice/v1/rest/gateway/router.go`).

| Capability | REST | gRPC / Unix | QUIC (under `0x2F`) | MCP | Embedded |
|---|---|---|---|---|---|
| Gateway status | `GET /api/v1/gateway/status` | `GetGatewayStatus` | `OpGatewayStatus` (`0x01`) | `gateway_status` | ✅ |
| Set gateway mode | `POST /api/v1/gateway/mode` | `SetGatewayMode` | `OpGatewaySetMode` (`0x02`) | `gateway_mode_set` | ✅ |
| Gateway telemetry snapshot | `GET /api/v1/gateway/state/{id}` | `GetGatewaySnapshot` | `OpGatewaySnapshot` (`0x15`) | `gateway_snapshot` | ✅ |
| List reported snapshots | `GET /api/v1/gateway/state` | `ListGatewaySnapshots` | `OpGatewayListSnapshots` (`0x16`) | `gateway_snapshots` | ✅ |
| Get admitted overlay VTEP | `GET /api/v1/sdn/gateway/overlay/vteps/{vtep}?gateway_id=<id>` | `GetGatewayAdmittedVTEP` | `OpGatewayAdmittedVTEP` (`0x17`) | `gateway_admitted_vtep` | ✅ |
| List admitted overlay VTEPs | `GET /api/v1/sdn/gateway/overlay/vteps?gateway_id=<id>` | `ListGatewayAdmittedVTEPs` | `OpGatewayListAdmittedVTEPs` (`0x18`) | `gateway_admitted_vteps` | ✅ |

**The snapshot is served from the telemetry the control plane holds** (§8),
which is why its REST form is the `state` route rather than a second path:
one document, one cache, five transports. On a node that runs its own
gateway, `GetGatewaySnapshot` with an empty `gateway_id` returns that
gateway's live state instead. A `gateway_id` that has never reported is
`NotFound` — never an empty snapshot, which would read as a gateway running
nothing. The document's sections and their provenance are in
[`engineering.md`](engineering.md) §8; the CLI form is
`platformctl sdn gateway snapshot [--gateway-id <id> | --all]`.

The overlay section of the snapshot includes the local VTEP, underlay bridge,
OpenFlow table ids, admitted VTEPs, and the neighbor-discovery counters the
gatewayd overlay handler maintains: punted, answered, meter-dropped,
queue-dropped, and fell-through. It also counts the routes refused for
claiming the anycast gateway's address (`refused_bindings`) and the replays of
a refused VTEP's routes that failed (`refused_replays`). The admitted-VTEP read/list verbs are backed
by the same service layer and are exposed on REST, gRPC, QUIC, MCP, Unix and
the SDK/CLI; they return `NotFound` for an address that is not currently
admitted, and `Unavailable` (REST 503) on a gateway with no overlay section.
Both REST servers serve the two `GET` routes. The web router
(`pkg/webservice/v1/rest/gateway/vteps.go`) answers the protobuf JSON of the
RPC in its envelope, with `deviceId` and `profileId` as decimal strings, and
refuses a `{vtep}` that is not an IP address with 400; the daemon answers the
bare record. The Go SDK reaches them on every transport: REST uses the daemon's
two `GET` routes, QUIC translates to and from the
`Gateway*AdmittedVTEP*` wire structs (whose field names differ from the pb
messages, with `verdict_at` as Unix seconds), and REST and MCP wrap the bare
single-VTEP record into `GetGatewayAdmittedVTEPResponse.vtep`.

When the daemon has no snapshot reader wired, the snapshot and admitted-VTEP
reads answer "not configured", never "not implemented": `StatusUnavailable`
on QUIC, 503 on the two admitted-VTEP REST routes, and "service not
available: gateway" from MCP, which carries the `Unavailable` class.

**Every transport answers status and mode from the one gateway gRPC
service.** QUIC, MCP and the daemon REST routes `GET /api/v1/sdn/gateway/status`
and `PUT /api/v1/sdn/gateway/mode` (`pkg/api/rest/gateway_handlers.go`; note
the method: the webservice's `/api/v1/gateway/mode` is `POST`) bind to it in
`pkg/api/daemon/gateway_status_bindings.go`; gRPC, Unix and the
embedded SDK call it directly, and `/api/v1/gateway/*` proxies gRPC. The
service reads the gateway that runs in the same process. `platformd` runs
none (`gatewayd` constructs it), so on a live control plane both verbs answer
"not configured" everywhere: `Unavailable` on gRPC and Unix, 503 on REST,
`StatusUnavailable` on QUIC, and the service error from MCP.

The mode is a bitmask: overlay `1`, edge `2`, transit `4`. Every transport
refuses an empty set or an undefined bit before it asks the gateway:
`InvalidArgument` on gRPC and Unix, 400 on REST, `StatusInvalidArgument` on
QUIC.
MCP's `gateway_mode_set` takes names (`overlay`, `edge`, `transit`) and
refuses any other name; its result spells the active modes out beside the
bitmask.

**`SetGatewayMode` is the deprecated compatibility surface.** `GatewayMode`
carries a deprecation notice in `pkg/sdn/gateway/compat.go` and maps only three
of the service sections. It is documented here because it exists and is
callable, not because it is the way to configure a gateway — see
[architecture.md](architecture.md).

---

## 3. BGP

The five BGP methods (status, peers, announce, withdraw, announced prefixes)
are routed on every transport but not backed: `platformd` holds no BGP
speaker, so each answers the typed "not configured" (§11). Backing them needs
the same control-plane link to gatewayd-resident services as §5a.
REST withdraw carries the prefix as the `prefix` query parameter, URL-encoded
(`DELETE /api/v1/gateway/bgp/prefixes?prefix=203.0.113.0%2F24`), and a
`DELETE` body is ignored. A missing or malformed prefix is refused with 400
and the same reason gRPC returns (`prefix is required`, `invalid prefix`).
The daemon REST stack (`pkg/api/rest/gateway_handlers.go`) also serves the BGP
verbs, under `/api/v1/sdn/gateway/bgp/*`, and its withdraw carries the
prefix in the path, decoded with `url.PathUnescape`
(`DELETE /api/v1/sdn/gateway/bgp/prefixes/203.0.113.0%2F24`). The
per-transport table and the validation order are in [BGP API](../sdn/bgp/api.md).

---

## 4. IPAM

REST carries the full pool CRUD under `/api/v1/sdn/gateway/ipam`
(`pkg/webservice/v1/rest/gateway/ipam.go`, the WebUI's Networking → IPAM
contract — see [`docs/sdn/ipam/`](../sdn/ipam/); the daemon REST stack serves
the same routes from `pkg/api/rest/gateway_handlers.go`), plus a reduced
read-oriented set under `/api/v1/gateway/ipam`; gRPC and MCP carry full pool
CRUD. QUIC has both the gateway-category sub-opcodes and a dedicated **IPAM
category opcode `0x3F`**.

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| List pools | `GET /api/v1/sdn/gateway/ipam/pools` (`?zone=`); also `GET /api/v1/gateway/ipam/pools` | `ListIPAMPools` | `OpGatewayListIPAMPools` (`0x08`) | `gateway_ipam_pools` | ✅ |
| Create pool | `POST /api/v1/sdn/gateway/ipam/pools` | `CreateIPAMPool` | `OpGatewayCreateIPAMPool` (`0x0C`) | `gateway_ipam_pool_create` | ✅ |
| Get pool | `GET /api/v1/sdn/gateway/ipam/pools/{id}` | `GetIPAMPool` | `OpGatewayGetIPAMPool` (`0x0E`) | `gateway_ipam_pool_get` | ✅ |
| Update pool | `PUT /api/v1/sdn/gateway/ipam/pools/{id}` | `UpdateIPAMPool` | `OpGatewayUpdateIPAMPool` (`0x0F`) | `gateway_ipam_pool_update` | ✅ |
| Delete pool | `DELETE /api/v1/sdn/gateway/ipam/pools/{id}` | `DeleteIPAMPool` | `OpGatewayDeleteIPAMPool` (`0x0D`) | `gateway_ipam_pool_delete` | ✅ |
| List allocations | `GET /api/v1/sdn/gateway/ipam/allocations` (`?pool_id=`); also `GET /api/v1/gateway/ipam/allocations` | `ListAllocations` | `OpGatewayListAllocations` (`0x0B`) | `gateway_ipam_allocations` | ✅ |
| Allocate IP | `POST /api/v1/sdn/gateway/ipam/allocations`; also `POST /api/v1/gateway/ipam/allocations` | `AllocateIP` | `OpGatewayAllocateIP` (`0x09`) | `gateway_ipam_allocate` | ✅ |
| Release IP | `DELETE /api/v1/sdn/gateway/ipam/allocations/{ip}`; also `DELETE /api/v1/gateway/ipam/allocations?ip=<ip>` | `ReleaseIP` | `OpGatewayReleaseIP` (`0x0A`) | `gateway_ipam_release` | ✅ |

The `/sdn/gateway/ipam` surface wraps the documented snake_case objects in
the standard platform response envelope (`{code, error, success, payload}`);
the reduced `/gateway/ipam` surface keeps its protojson payloads.

On the web service both surfaces are for an administrator of the system tenant
whose token holds the scope of the RPC (§10):

| Route | Scope |
|---|---|
| List pools, Get pool, List allocations | `sdn:read` |
| Create pool, Update pool, Allocate IP, Release IP | `sdn:write` |
| Delete pool | `sdn:delete` |

QUIC alone pages the two lists, with `limit` and `offset`; each reply carries
the page's `count` and the `total`. Pools are sorted by ID, allocations by pool
then address, both as text. A `limit` of zero, or none, is every entry from `offset` on;
a negative one is 100, and the cap is 1000. A reply larger than the 16 MiB a
frame carries is refused with `StatusResourceExhausted`: ask for pages. The Go
SDK's QUIC client pages until it holds the `total`, so it returns the whole
list on every transport. The pages are separate reads, so a list that changes
while it is paged can repeat or miss an entry.

**Every IPAM verb is served from the allocator `platformd` owns**, on every
transport; the MCP tools live in `pkg/api/daemon/gateway_ipam_tools.go`.
A pool update changes only what it names on REST, QUIC and MCP. The gRPC
`UpdateIPAMPool` replaces `zone` and `description` outright, and either
duration whenever it is not negative: send `-1` to keep a duration, and the
current zone and description to keep those. `platformctl sdn ipam pool
update` does that for every flag it was not given.

**The Go SDK client carries status, mode and every IPAM verb on every
transport.** Over REST it uses the full `/api/v1/sdn/gateway/ipam` surface
(`sdk/go/transport/rest/gateway_ipam.go`). Over QUIC it uses the `0x2F`
sub-opcodes (`sdk/go/transport/quic/gateway_status_ipam.go`), and over MCP
the `gateway_*` tools (`sdk/go/transport/mcp/gateway_status_ipam.go`). gRPC,
Unix and embedded call the service directly. The client maps the gRPC
`UpdateIPAMPool` onto the REST, QUIC and MCP updates, which change only what
they name:

- A `-1` duration is omitted, and a positive one is sent.
- `update_window` sends the whole window, so an empty bound or reserved list
  clears it, as on gRPC.

Before anything is sent, the client refuses with `InvalidArgument` what a
transport cannot carry:

- On REST, QUIC and MCP: a zero duration, because those updates keep a
  duration they are not given.
- On MCP only:
  - an inactivity timeout;
  - a caller-chosen pool ID on create;
  - a duration that is not a whole number of seconds.

An empty zone or description is kept on those three transports, not cleared.

---

## 5. Load balancer

| Capability | REST | gRPC / Unix | QUIC (under `0x2F`) | MCP | Embedded |
|---|---|---|---|---|---|
| LB status | `GET /api/v1/sdn/gateway/lb/status` | `GetLBStatus` | `OpGatewayLBStatus` (`0x35`) | `gateway_lb_status` | ✅ |
| Add VIP | `POST /api/v1/sdn/gateway/lb/vips` | `AddVIP` | `OpGatewayLBAddVIP` (`0x30`) | `gateway_lb_vip_add` | ✅ |
| Get VIP | `GET /api/v1/sdn/gateway/lb/vips/{protocol}/{address}/{port}` | `GetVIP` | `OpGatewayLBGetVIP` (`0x32`) | `gateway_lb_vip_get` | ✅ |
| List VIPs | `GET /api/v1/sdn/gateway/lb/vips` | `ListVIPs` | `OpGatewayLBListVIPs` (`0x33`) | `gateway_lb_vip_list` | ✅ |
| Remove VIP | `DELETE /api/v1/sdn/gateway/lb/vips/{protocol}/{address}/{port}` | `RemoveVIP` | `OpGatewayLBRemoveVIP` (`0x31`) | `gateway_lb_vip_remove` | ✅ |
| Set VIP backends | `PUT /api/v1/sdn/gateway/lb/vips/{protocol}/{address}/{port}/backends` | `SetVIPBackends` | `OpGatewayLBSetVIPBackends` (`0x34`) | `gateway_lb_vip_set_backends` | ✅ |

On the daemon's REST server the routes are registered by
`GatewayHandlers.registerLBRoutes` (`pkg/api/rest/gateway_lb_handlers.go`). QUIC sub-opcodes are in
`pkg/api/quic/gateway_lb_handlers.go`. A VIP is keyed by protocol, address
and port on every transport. The add body is
`{address, port, protocol, algorithm?, backends: [{address, port, weight?}]}`;
set-backends takes `{backends: [...]}` and replaces the whole set. A VIP read
returns its `ct_zone`, `group_id` and per-backend `healthy` flag.

The webservice serves the same six paths through `NewLBRouter`
(`pkg/webservice/v1/rest/gateway/lb.go`), with the same JSON in the `payload`
field of its response envelope. Only an
administrator of the system tenant reaches them there: the load balancer is
one gateway that every tenant shares, with no tenant filter. A path or body
port outside 1-65535 is answered 400 and never reaches the service. An add or
set-backends body over 8 MiB is answered 400 unread: the limit admits the
largest VIP the 4 MiB gRPC message to the service can carry.

Each web route also needs the scope of its RPC, the same scope gRPC requires
(§10):

| Route | Scope |
|---|---|
| LB status, Get VIP, List VIPs | `sdn:read` |
| Add VIP, Set VIP backends | `sdn:write` |
| Remove VIP | `sdn:delete` |

The checks run in this order, and each refusal is 403 with no call to the
service: the `admin` role, then the system tenant, then the scope. A web
service built without a scope authorizer refuses every gateway route with 403.
An administrator holding only `sdn:read` can read VIPs but not change them.
On a node with no load balancer the web routes answer the not-configured 503
of §11.

On a live platform these verbs reach the load balancer in `gatewayd` over
live IPC (see §5a); without a datapath socket they answer "not configured".

---

## 5a. NAT64 translator

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| NAT64 status | `GET /api/v1/sdn/gateway/nat64/status` | `GetNAT64Status` | `0x39` (`sdk/go/wire/quicwire/gateway_nat64.go`) | `gateway_nat64_status` | ✅ |

The web service serves the status path too, admin of the system tenant only,
with `sdn:read` (`pkg/webservice/v1/rest/gateway/nat64.go`); the order of
the checks and the not-configured answer are as for the load balancer (§5).

> **Production status: served over live IPC.** The translator, the
> load balancer (§5) and perf (§6) run in `gatewayd`'s datapath child.
> `platformd` reaches them by dialling that child's control socket directly,
> `sdn.gateway.datapath-socket` in platformd's configuration (normally
> gatewayd's `<process.runtime-dir>/datapath.sock`; see [user.md](user.md)), and builds the gateway service on an IPC client
> (`pkg/api/daemon/gateway_backends.go`). Every read and control action is a
> live call to `GatewayServicesService` (`pkg/sdn/gateway/ipc/proto/ipc.proto`);
> nothing is served from the telemetry snapshot, which stays telemetry.
>
> - **Child unreachable.** The dial is lazy, so `platformd` starts before
>   `gatewayd`. A call that cannot reach the child answers unavailable on
>   every transport: `Unavailable` on gRPC and Unix, 503 on REST,
>   `StatusUnavailable` on QUIC, and "service not available" from MCP. The
>   backend is configured, so the answer carries no `SERVICE_NOT_CONFIGURED`
>   detail (§11).
> - **Child without the service.** A child that answers but does not have the
>   service (perf when it runs without an OVS runtime, or a load balancer or
>   NAT64 section its configuration does not enable) says so in its refusal
>   (`ServiceRefusal.not_configured`), and the call answers
>   `SERVICE_NOT_CONFIGURED` (§11).
> - **No datapath socket (single-process mode).** The load balancer and
>   NAT64 answer `SERVICE_NOT_CONFIGURED` (§11); perf falls back to
>   `platformd`'s local OVS perf service.
> - **Access.** The child admits `platformd`'s uid to these methods only
>   through `process.platform-uids` (`pkg/sdn/gateway/ipc/policy.go`).
>
> What is proven:
> - The verb is routed on every transport (`TestNAT64StatusMultiProtocol`).
> - The production wiring serves all three backends from a real IPC server
>   (`TestNew_ServesGatewayBackendsOverIPC`).
> - The translator itself works end to end (`make integration-test-nat64`).

Read-only by design: the translator has no runtime verbs. Its `pool6`,
`pool4` and session lifetimes are declarative — they come from the `nat64:`
section and are reconciled, so there is nothing an operator would set over
an API that the desired configuration would not immediately undo. The
session table is the kernel's and is not the platform's to mutate.

What comes back is what the kernel reported, not what the configuration
asked for. `instance_present` false on an `active` service means the
translator's instance disappeared underneath a started section, which is
the failure this surface exists to make visible.

Every transport carries the same ten fields, converted through one shared
function per transport family so the transports cannot drift:

| Field | Meaning |
|---|---|
| `active` | The service is started |
| `instance_present` | The kernel held the instance at the last check |
| `prefix` | The RFC 6052 translation prefix in use |
| `instance` | The kernel instance name |
| `sessions` | Live translation sessions |
| `pool4_used` | Allocated address:port pairs |
| `module_version` | The translator's reported version |
| `flow_count` | Pipeline flows the service holds |
| `last_reconcile` | When the translator and flows were last converged |
| `last_error` | The last reconcile failure, absent when the last succeeded |

On the wire, the daemon's REST server and MCP carry the bare status object
above; the webservice carries it in its envelope's `payload`. QUIC carries
it under `status`, with `last_reconcile` in Unix seconds. gRPC wraps it in
`GetNAT64StatusResponse.status`. The Go SDK's REST, MCP and QUIC adapters
each decode their transport's shape into that reply: REST and MCP through
`sdk/go/services/gateway.DecodeNAT64StatusJSON`, QUIC through its own
category decoder. A missing decoder does not fail loudly. It returns an
empty status, or for QUIC an Internal error once the translator has
reconciled. `TestNAT64StatusResponse_DecodesThroughTheSDK` in
`pkg/api/rest` pins the served JSON to the decoder.

Error mapping, the same on every transport:

| Cause | gRPC / Unix | REST | QUIC | MCP |
|---|---|---|---|---|
| Section not running (may be starting, or refused and fixable in configuration) | `Unavailable` | 503 | `StatusUnavailable` | "service not available" |
| Kernel cannot carry the translator (no retry helps until someone loads the module) | `FailedPrecondition` | 409 | `StatusInvalidRequest` | the error, with the kernel's reason |
| Anything else | `Internal` | 500 | `StatusInternalError` | the error |

The gateway's QUIC handlers carry `FailedPrecondition` as
`StatusInvalidRequest`, not as `StatusFailedPrecondition` (`0x0C`). The Go SDK reads that byte as `InvalidArgument`. The
kernel's reason is in the message on every transport.

---

## 6. Performance and datapath statistics

| Capability | REST | gRPC / Unix | QUIC (under `0x2F`) | MCP | Embedded |
|---|---|---|---|---|---|
| Flow-programming measurement | `POST /api/v1/sdn/gateway/perf/flows` | `GetPerfFlows` | `OpGatewayPerfFlows` (`0x36`) | `gateway_perf_flows` | ✅ |
| Datapath statistics | `GET /api/v1/sdn/gateway/perf/datapath` | `GetPerfDatapath` | `OpGatewayPerfDatapath` (`0x37`) | `gateway_perf_datapath` | ✅ |
| Conntrack statistics | `GET /api/v1/sdn/gateway/perf/conntrack` | `GetPerfConntrack` | `OpGatewayPerfConntrack` (`0x38`) | `gateway_perf_conntrack` | ✅ |

**Flow measurement mutates the bridge.** It installs ephemeral flows into the
dedicated perf table 250 under cookie `0xF1BE00FF00000000`, times the install,
and removes them with one cookie-scoped delete
(`pkg/sdn/gateway/services/perf/service.go`). Each flow carries an OpenFlow hard
timeout of 60 seconds (`FlowHardTimeout`, not a setting): a run whose delete
fails returns an error, and the switch removes the flows it left by itself.
The flow table changes, which is why the measurement is a REST `POST`
and why its MCP tool needs `sdn:write` while the two read verbs need
`sdn:read` (`pkg/api/mcp/tool_permissions.go`).

The webservice serves the two read paths, `perf/datapath` (`?bridge=`) and
`perf/conntrack` (`?zone=`, an unsigned 16-bit zone; absent means every zone,
any other value is 400), admin of the system tenant only, with `sdn:read`
(`pkg/webservice/v1/rest/gateway/perf.go`). A query string that does not
parse is 400 and never reaches the service, so a malformed `?zone=` cannot read
every zone. The order of the checks and the not-configured answer are as for
the load balancer (§5).

The web service serves the flow measurement at the daemon's path and with its
JSON, behind the same checks but with `sdn:write`. The body is one JSON object
of at most 4 KiB with the fields `count`, `batch` and `bridge`, all optional:
`{}` measures 1000 flows, one by one, on the default bridge. An unknown field,
or anything after the object, is 400 and never reaches the service. A run gets
60 seconds; one that is cut short is an error, and its flows are removed. The
reply may take two minutes, whatever the server's write timeout is, so a client
waits that long.

The perf sub-opcodes are served by the same shared perf service as the other
transports; when the perf backend is not wired, they return
`StatusUnavailable` rather than failing as unknown opcodes. On a live
platform perf is measured by `gatewayd`'s datapath child over live IPC (see
§5a); in single-process mode it is `platformd`'s local OVS perf service.

---

## 7. Network zones at the gateway

Zone CRUD is `SDNService`'s (`CreateNetworkZone` and friends —
[`docs/sdn/api.md`](../sdn/api.md) §5), but the **QUIC** path and the **MCP**
tools are gateway-scoped:

| Capability | REST | gRPC / Unix | QUIC (under `0x2F`, `0x10`–`0x13`) | MCP | Embedded |
|---|---|---|---|---|---|
| List zones | `GET /api/v1/sdn/zones` | `SDNService.ListNetworkZones` | `OpGatewayListNetworkZones` (`0x10`) | `gateway_zone_list` | ✅ |
| Create zone | `POST /api/v1/sdn/zones` | `SDNService.CreateNetworkZone` | `OpGatewayCreateNetworkZone` (`0x11`) | `gateway_zone_create` | ✅ |
| Update zone | `PUT /api/v1/sdn/zones/{name}` | `SDNService.UpdateNetworkZone` | `OpGatewayUpdateNetworkZone` (`0x12`) | `gateway_zone_update` | ✅ |
| Delete zone | `DELETE /api/v1/sdn/zones/{name}` | `SDNService.DeleteNetworkZone` | `OpGatewayDeleteNetworkZone` (`0x13`) | `gateway_zone_delete` | ✅ |

There is no assign-network-to-zone operation, because a network is a zone;
`0x14` is retired. The zone object and its rules are in
[SDN api.md](../sdn/api.md) §5.

Zones are split across two gRPC services and two MCP prefixes. That is worth
knowing before searching for `sdn_zone_*` tools, which do not exist.

---

## 8. Control-plane liaison

A second REST router under the same `/api/v1/gateway` prefix
(`pkg/webservice/v1/rest/gateway/control_plane.go`) carries the gateway ⇄
control-plane conversation. These routes are served by the **control plane**,
consumed by gateways:

| Method | Path | Purpose | Authorization |
|---|---|---|---|
| GET | `/api/v1/gateway/state` | List reported gateway state | `admin` of the system tenant with `sdn:read` |
| GET | `/api/v1/gateway/state/{id}` | One gateway's state | `admin` of the system tenant with `sdn:read` |
| DELETE | `/api/v1/gateway/state/{id}` | Forget a gateway's state | `admin` of the system tenant with `sdn:delete` |
| POST | `/api/v1/gateway/telemetry` | Gateway pushes telemetry | body `gateway_id` **must equal** the client certificate CN |
| GET | `/api/v1/gateway/desired-config/{id}` | Gateway fetches its desired configuration | `{id}` **must equal** the client certificate CN |
| PUT | `/api/v1/gateway/vpn-leases/{id}` | Gateway records a management VPN lease it admitted or renewed ([docs/vpn/api.md](../vpn/api.md) §6) | `{id}` **must equal** the client certificate CN |
| DELETE | `/api/v1/gateway/vpn-leases/{id}/{tenant}/{lease}` | Gateway releases a lease it revoked | `{id}` **must equal** the client certificate CN |

**Both REST servers carry the four gatewayd-facing routes.** With a
`webservices:` listener they are on the webservice router
(`pkg/webservice/v1/router.go`) beside the operator `state` routes. A
daemon-only control plane — no `webservices:` section, so the daemon's own
REST server on 8443 is the REST listener — mounts the same four on that server
(`RESTServer.SetGatewayControlPlane`, wired by `wireGatewayControlPlane` in
`pkg/daemon/commands/gateway_control_init.go`), backed by the same telemetry
store and desired-configuration source. The operator `state` routes are not
mounted there; the snapshot is read through `GetGatewaySnapshot` on every
transport (§2). The certificate binding below is the same handler code on
both.

`desired-config` is the direction of authority made explicit: the control plane
decides, the gateway fetches. A gateway does not author its own configuration.
The control plane reads the document from the `gateway.desired:` block of its
own configuration (`version`, `load-balancer`, `nat`) and serves the same block
to every gateway; the `vpn` section comes from the VPN service
(`pkg/daemon/commands/gateway_control_init.go`).

The response payload is `{"gateway_id": …, "config": <DesiredConfig>}`, where
`config` is the typed wire contract `gwstate.DesiredConfig`
(`pkg/sdn/gateway/state/desired.go`):

```json
{
  "gateway_id": "edge-01-gateway",
  "version": "rev-4",
  "load_balancer": {"vips": [{"address": "198.18.200.10", "port": 443, "protocol": "tcp",
                             "backends": [{"address": "198.18.100.11", "port": 8443, "weight": 2}]}]},
  "nat": {"snat_internal_cidr": "198.18.100.0/24",
          "dnat": [{"protocol": "tcp", "external": "203.0.113.10:2022", "internal": "198.18.100.5:22"}]}
}
```

Every section is the *complete* desired state of that service, and only
sections a gateway can apply through a live service exist; an unknown key is
refused by the gateway rather than ignored. `version` is optional — a gateway
derives a content revision when it is absent. The gateway's telemetry
`Snapshot.desired_config` (`version`, `applied_at`, `attempted_at`,
`last_error`) reports what happened to the last document. See
[`engineering.md`](engineering.md) §5.

**A gateway reaches only its own record.** On the four gatewayd-facing routes the
control plane derives the caller's identity from the Subject Common Name of the
verified mTLS client certificate and compares it to the `gateway_id` the request
names — exactly, case-sensitively, verbatim (a CN with leading or
trailing whitespace is refused, never trimmed), with no alias or
override mechanism. A
request carrying no verified client certificate is refused **401**
(`ErrGatewayIdentityRequired`); a verified certificate naming another gateway is
refused **403** (`ErrGatewayIdentityMismatch`), and nothing is written or read.
Identity comes from the connection's `VerifiedChains`, so the listener requests
the certificate optionally (`tls.VerifyClientCertIfGiven`) and the TLS stack
verifies it against the configured `ClientCAs` before any handler runs — clients
that present no certificate, such as the WebUI, are unaffected on the shared
listener. Rationale and the field choice:
[`docs/gateway/engineering.md`](engineering.md) §5.

The three `state` routes are the WebUI's fleet-wide read and admin surface, so
they are not bound to a gateway certificate. They take the operator checks of
§10: `sdn:read` for the reads, as `GetGatewaySnapshot` and
`ListGatewaySnapshots` require, and `sdn:delete` to forget a gateway's state,
which has no RPC.

---

## 9. Trusted reverse proxy

Both REST servers serve the routes (`pkg/api/rest/proxy_handlers.go` and
`pkg/webservice/v1/rest/proxy/router.go`); QUIC through sub-opcodes
`0x20`–`0x2D` **multiplexed under the gateway category `0x2F`**.

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Create route | `POST /api/v1/proxy/routes` | `CreateRoute` | ✅ | `proxy_route_create` | ✅ |
| Get route | `GET /api/v1/proxy/routes/{id}` | `GetRoute` | ✅ | `proxy_route_get` | ✅ |
| Update route | `PUT /api/v1/proxy/routes/{id}` | `UpdateRoute` | ✅ | `proxy_route_update` | ✅ |
| Delete route | `DELETE /api/v1/proxy/routes/{id}` | `DeleteRoute` | ✅ | `proxy_route_delete` | ✅ |
| List routes | `GET /api/v1/proxy/routes` | `ListRoutes` | ✅ | `proxy_route_list` | ✅ |
| Create pool | `POST /api/v1/proxy/pools` | `CreatePool` | ✅ | `proxy_pool_create` | ✅ |
| Get pool | `GET /api/v1/proxy/pools/{id}` | `GetPool` | ✅ | `proxy_pool_get` | ✅ |
| Update pool | `PUT /api/v1/proxy/pools/{id}` | `UpdatePool` | ✅ | `proxy_pool_update` | ✅ |
| Delete pool | `DELETE /api/v1/proxy/pools/{id}` | `DeletePool` | ✅ | `proxy_pool_delete` | ✅ |
| List pools | `GET /api/v1/proxy/pools` | `ListPools` | ✅ | `proxy_pool_list` | ✅ |
| Get proxy config | `GET /api/v1/proxy/config` | `GetProxyConfig` | ✅ | `proxy_config` | ✅ |
| Get proxy status | `GET /api/v1/proxy/status` | `GetProxyStatus` | ✅ | `proxy_status` | ✅ |
| Reload proxy config | `POST /api/v1/proxy/reload` | `ReloadProxyConfig` | ✅ | `proxy_config_reload` | ✅ |
| Get zone matrix | `GET /api/v1/proxy/zone-matrix` | `GetZoneMatrix` | ✅ | `proxy_zone_matrix` | ✅ |

`GetZoneMatrix` is the join between proxy routing and SDN zoning: it reports
which zones may reach which, so a route's reachability is derived rather than
configured twice.

---

## 10. Authorization

Platform tokens carry an `scp` claim as `"<resource>:<action>"`.
The gRPC scope catalog (`pkg/api/grpc/method_permissions.go`) is
**default-deny**: a method absent from it is refused with `PermissionDenied`.

**`GatewayService` is fully scoped** under resource `sdn`: the VIP, snapshot,
perf, IPAM, BGP, status and mode RPCs all carry `sdn:read`, `sdn:write` or
`sdn:delete`. `GetPerfFlows` needs `sdn:write` because it installs and removes
ephemeral flows; its web service route checks the same scope (§6). **`ProxyService` is fully scoped** under `proxy`
([`docs/proxy/api.md`](../proxy/api.md) §7).

On MCP, the `gateway_ipam_*`, `gateway_lb_*`, `gateway_nat64_status`,
`gateway_zone_*`, `gateway_snapshot*`, `gateway_perf_*`, `gateway_status` and
`gateway_mode_set` tools carry the same `sdn:*` permissions as their gRPC twins:
`gateway_status` needs `sdn:read` like `GetGatewayStatus`, and
`gateway_mode_set` needs `sdn:write` like `SetGatewayMode`. The
`gateway_bgp_*` tools do the same: `gateway_bgp_status`, `gateway_bgp_peers`
and `gateway_bgp_prefixes` need `sdn:read`, and `gateway_bgp_announce` and
`gateway_bgp_withdraw` need `sdn:write`, because changing what the fabric
advertises is a write.

The VIP `port`, a backend's `port` and `weight`, and the `count` and `zone` of
the `gateway_perf_*` tools are whole numbers. A negative number, a fraction,
text or a number above the field's range is refused with `InvalidArgument` by
an error that names the argument, before the gateway is called.

`TestGRPCMethodCatalog_CoversEveryRegisteredMethod` enumerates `GatewayService`
from its registered descriptor, so an RPC added to `gateway.proto` without a
catalog entry fails `make test`.

The admitted-VTEP reads (`GetGatewayAdmittedVTEP`, `ListGatewayAdmittedVTEPs`
and the `gateway_admitted_vtep(s)` MCP tools) require `sdn:read`, the same
scope as the snapshot they are read from. Each entry names the admitted
device's ID, serial and hostname. `sdn:read` is a role permission that a tenant
role can carry, and no transport except REST can yet require a system-tenant
caller, so a tenant granted `sdn:read` sees the fabric's device
identities.

### REST is split by principal, and only the operator half is role-gated

**Operator half — requires an authenticated `admin` of the system tenant with
the scope of the route's RPC:** the `GatewayService` surface
(`/gateway/status`, `/gateway/mode`, `/gateway/bgp/**`, `/gateway/ipam/**`,
`/sdn/gateway/ipam/**`, `/sdn/gateway/overlay/vteps`,
`/sdn/gateway/overlay/vteps/{vtep}`) and the fleet-wide control-plane state surface
(`GET /gateway/state`, `GET|DELETE /gateway/state/{id}`). An anonymous BGP
announce is a route hijack; an anonymous IPAM allocation is address exhaustion.

| Route | Scope |
|---|---|
| `GET /gateway/status`, `GET /gateway/bgp/{status,peers,prefixes}` | `sdn:read` |
| `POST /gateway/mode`, `POST /gateway/bgp/prefixes`, `DELETE /gateway/bgp/prefixes` | `sdn:write` |
| `/gateway/ipam/**`, `/sdn/gateway/ipam/**` | per verb, see §4 |
| `GET /sdn/gateway/overlay/vteps`, `GET /sdn/gateway/overlay/vteps/{vtep}` | `sdn:read` |
| `GET /gateway/state`, `GET /gateway/state/{id}` | `sdn:read` |
| `DELETE /gateway/state/{id}` | `sdn:delete` |

The checks run in the order of §5: the role, the system tenant, the scope. Each
refusal is 403 with no call to the service. A web service built without a scope
authorizer refuses every one of these routes with 403, and
`/api/v1/capabilities` lists them as not configured, naming `platform-token`.

**gatewayd-facing half — NOT role-gated, because it is already
authenticated:** `POST /gateway/telemetry`, `GET
/gateway/desired-config/{id}`, `PUT /gateway/vpn-leases/{id}` and `DELETE
/gateway/vpn-leases/{id}/{tenant}/{lease}` require a **verified mTLS client certificate**
and bind the request's `gateway_id` to that certificate's Common Name — 401
without a certificate, 403 when the id names another gateway
(`ControlPlane.authenticatedGateway`). Their caller is gatewayd, whose
credential is a certificate rather than a bearer token, so a role guard in
front of them would break every gateway in the fleet.

The correct reading of that half is **not** "unauthenticated" but
"authenticates differently". The division is by principal, not by verb,
and it is enforced by `ControlPlane.RegisterRoutes` versus
`ControlPlane.RegisterGatewayFacingRoutes`, asserted exactly and for
disjointness in that package's tests.

The `/gateway/state` routes carry the same RBAC role guard as the rest of the
API, then the tenant and scope checks above. The role guard is REST's only; the
other transports use the scopes above. See
[`docs/auth/architecture.md`](../auth/architecture.md) §6c.

---

## 10a. Edge onboarding exchange

The `edge` section's onboarding listener is not one of the six transports: a
device that is not yet trusted has no platform credential to call them with.
It is a plain TCP listener on the section's `listen` address
(`pkg/sdn/gateway/services/edge`), opened in the process that runs `edge` and
admitted through the host filter on that port only.

The exchange is newline-delimited JSON, one message per line, on one
connection. `[]byte` fields are base64 (Go's `encoding/json`).

| Step | Sender | Message |
|---|---|---|
| 1 | device | `{"device_id": <uint64, not 0>}` |
| 2 | gateway | `{"challenge_id": "<id>", "nonce": "<base64>"}` — issued by platformd (`IssueAttestationChallenge`) |
| 3 | device | `{"evidence": "<base64>"}` — the EK, quote and IDevID as one blob platformd appraises |
| 4 | gateway | `{"admitted": true}` or `{"admitted": false, "reason": "<text>"}` |

After step 4 with `admitted: true` the gateway holds the session open; the
admission lasts as long as the connection, and anything more the device sends
is discarded. A refusal closes the connection.

**Admission fails closed.** The gateway passes the challenge and the evidence
to platformd's device service (`AttestDeviceWithChallenge`) and admits the
device only when the verdict is `verified`. Every other outcome is a refusal
with `admitted: false`:

| Cause | `reason` |
|---|---|
| `max-devices` sessions already open (refused before any read) | `max-devices sessions are open` |
| Step 1 not JSON, longer than 64 KiB, or `device_id` 0 | `malformed hello` |
| platformd unreachable, or no challenge id or nonce | `no attestation challenge` |
| Step 3 not JSON, longer than 64 KiB, or empty evidence | `malformed or empty evidence` |
| platformd error or no verdict | `attestation could not be verified` |
| Verdict not verified | `attestation not verified: <platformd's message>` |
| The device is already admitted on another session | `device already admitted on another session` |

Steps 1 to 4 share one deadline (30 s); a device that is slower is dropped.
`reason` is operator-facing text, not a contract; a device reads `admitted`.

---

## 11. Status and error mapping

| QUIC byte | Name | REST | Gateway cause |
|---|---|---|---|
| `0x00` | `StatusOK` | 200 | — |
| `0x01` | `StatusInvalidRequest` | 400 | Payload that does not decode; also a failed precondition, which is 409 on REST (the NAT64 module, §5a) |
| `0x02` | `StatusNotFound` | 404 | Unknown pool, VIP, route or gateway ID |
| `0x03` | `StatusUnauthorized` | 401 | Missing or invalid platform token |
| `0x04` | `StatusInternalError` | 500 | Any other failure |
| `0x06` | `StatusAlreadyExists` | 409 | Duplicate pool, VIP or route |
| `0x07` | `StatusPermissionDenied` | 403 | Missing scope |
| `0x08` | `StatusResourceExhausted` | 429 on the webservice, 503 on the daemon's REST server | IPAM pool exhausted |
| `0x09` | `StatusInvalidArgument` | 400 | Missing or malformed mode, prefix, pool, address, VIP or route |
| `0x0A` | `StatusUnavailable` | 503 | A service section not enabled or its backend not wired |

**`StatusUnavailable` is the normal answer for a disabled service section.** A
gateway with `bgp` off answers BGP calls with 503, not 404 — the capability
exists and is switched off, which is a different thing from not existing.

Two conditions share that 503, and they are told apart by a
`google.rpc.ErrorInfo` detail on the status, not by the message text:

| Condition | Detail | Client reads it as |
|---|---|---|
| No gateway service on this node (a control plane) | `ErrorInfo{reason: SERVICE_NOT_CONFIGURED, domain: go-trusted-platform, metadata.service: gateway}` | topology — render the role state |
| Configured but stopped, or a transient backend failure | none | an error to surface |

The load balancer, NAT64 translator and perf backends are each optional
inside a gateway service. A call to one the service was built without,
or that a reachable datapath child reports it does not have, answers
`Unavailable` with the same `SERVICE_NOT_CONFIGURED` detail
(`metadata.service: gateway`); a backend that is configured but fails, for
example an unreachable datapath child, answers plain `Unavailable` with no
detail. On the web service, that call answers 503 with `reason`
`SERVICE_NOT_CONFIGURED`. `/capabilities` lists the routes of each absent
backend as disabled, separately for each one, with the reason
`not-configured: gateway-load-balancer`, `not-configured: gateway-nat64` or
`not-configured: gateway-perf`; the routes of the backends that are present
stay enabled. The listing asks each backend again on every request, so it
follows a datapath child that starts after `platformd`; while the child is
unreachable its routes stay enabled.

The gateway and the BGP speaker are listed the same way. On a node with no
gateway, `GET /api/v1/gateway/status` and `POST /api/v1/gateway/mode` are
disabled with the reason `not-configured: gateway`. On a node with no BGP
speaker, the five `/api/v1/gateway/bgp` routes are disabled with the reason
`not-configured: gateway-bgp`. A gateway or speaker that is configured but
stopped, or that does not answer, leaves its routes enabled. The pool,
allocation and `/api/v1/gateway/state` routes need neither and stay enabled.

REST lifts the detail into the error body's `reason`/`service` fields, so the
same rule holds on every transport. The `error` prose is operator-facing and is
explicitly **not** a contract. See [`docs/web/api.md`](../web/api.md) §4 for the
platform-wide picture.

---

## 12. Versioning

REST under `/api/v1`; gRPC package `platform.v1`. The one deprecated element is
`GatewayMode` and its `SetGatewayMode` RPC / `gateway_mode_set` tool /
`POST /api/v1/gateway/mode` route — retained for compatibility during the
migration to config-driven service sections.
