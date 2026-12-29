# BGP Speaker — API

> **Status: NORMATIVE** · Scope: the BGP capabilities of `GatewayService` on every transport · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. The six transports

The transport model, the QUIC frame format, the status bytes and the
platform-wide authorization picture are in
[`docs/daemon/api.md`](../daemon/api.md). They are not repeated here. Unix is
gRPC over a Unix domain socket, and the embedded transport calls the same
method in process, so the three share a column.

The BGP capabilities are five methods of `platform.v1.GatewayService`
(`pkg/api/grpc/proto/gateway.proto`). They are implemented by
`pkg/api/daemon/gateway_bgp_grpc.go`.

| Capability | gRPC / Unix / embedded | REST (webservice) | REST (daemon) | QUIC (`0x2F`) | MCP | Permission (gRPC, QUIC, MCP) |
|---|---|---|---|---|---|---|
| Speaker status | `GetBGPStatus` | `GET /api/v1/gateway/bgp/status` | `GET /api/v1/sdn/gateway/bgp/status` | `0x03` | `gateway_bgp_status` | `sdn:read` |
| List peers | `ListBGPPeers` | `GET /api/v1/gateway/bgp/peers` | `GET /api/v1/sdn/gateway/bgp/peers` | `0x04` | `gateway_bgp_peers` | `sdn:read` |
| Announce a prefix | `AnnouncePrefix` | `POST /api/v1/gateway/bgp/prefixes` | `POST /api/v1/sdn/gateway/bgp/prefixes` | `0x05` | `gateway_bgp_announce` | `sdn:write` |
| Withdraw a prefix | `WithdrawPrefix` | `DELETE /api/v1/gateway/bgp/prefixes?prefix=` | `DELETE /api/v1/sdn/gateway/bgp/prefixes/{prefix}` | `0x06` | `gateway_bgp_withdraw` | `sdn:write` |
| List announced prefixes | `ListAnnouncedPrefixes` | `GET /api/v1/gateway/bgp/prefixes` | `GET /api/v1/sdn/gateway/bgp/prefixes` | `0x07` | `gateway_bgp_prefixes` | `sdn:read` |

Where each column is defined:

- **gRPC:** the methods are in `gateway_bgp_grpc.go`; permissions are in
  `pkg/api/grpc/method_permissions.go`.
- **Embedded:** `registerGatewayHandlers` (`sdk/go/transport/embedded/dispatch.go`).
- **REST (webservice listener):** `pkg/webservice/v1/rest/gateway/router.go`.
- **REST (daemon listener):** `pkg/api/rest/gateway_handlers.go`.
- **QUIC:** the opcodes are `OpGatewayBGPStatus`, `OpGatewayBGPPeers`,
  `OpGatewayAnnouncePrefix`, `OpGatewayWithdrawPrefix` and
  `OpGatewayListPrefixes` (`sdk/go/wire/quicwire/gateway_opcodes.go`), under
  `OpGatewayCategory`. Dispatch is in `pkg/api/quic/gateway_handlers.go`,
  permissions in `pkg/api/quic/opcode_permissions.go`.
- **MCP:** the tools are in `pkg/api/mcp/gateway_tools.go`, permissions in
  `pkg/api/mcp/tool_permissions.go`.
- **Caller:** the speaker and its routes are the whole deployment's, so every
  method, on every listener, needs an `admin` of the system tenant besides the
  scope in the table. A caller of another tenant, a token with the scope and no
  `admin` role, and a call with no identity are refused with PermissionDenied
  (REST 403) before the routing process is called (`authorizeBGP`,
  `pkg/api/daemon/gateway_bgp_grpc.go`). A client certificate proves the
  tenant, not a role: its holder has the roles of the one active IAM user of
  the system tenant with its email address or, without one, its common name,
  and is refused when there is no such user. A certificate with neither name is
  refused too. A certificate carries no scope, so with a remote go-quicbaas IAM
  that user also needs the permission in the table, `sdn:read` or `sdn:write`,
  from its policy enforcement point; a denial or a check that fails is a
  refusal. The embedded IAM has no such point: there the stored `admin` role
  decides alone. The configured quicbaas transport chooses between the two.
  Root on the node's own Unix socket is the operator.
- **REST authorization:** the webservice's `/gateway/bgp/**` routes are gated to
  `admin` ([auth architecture](../auth/architecture.md)). They also need a
  caller of the system tenant and the scope of the gRPC method: `sdn:read` for
  the reads, `sdn:write` to announce or withdraw. A caller whose session carries
  no scopes gets 403 (`guardBGPRoutes`, `pkg/webservice/v1/router.go`). On the daemon
  listener, each route needs the permission of its gRPC method
  (`pkg/api/daemon/rest_scope.go`).

Request fields:

- `AnnouncePrefix`: `prefix` (required) and `next_hop` (optional). The MCP tool
  takes the same two arguments. Both REST routes answer 201.
- `WithdrawPrefix`: `prefix` (required). Over the webservice REST listener it
  travels as the URL-encoded `prefix` query parameter
  (`DELETE /api/v1/gateway/bgp/prefixes?prefix=203.0.113.0%2F24`). The SDK's
  REST adapter puts it there and the handler reads only the query, so a
  `DELETE` body is ignored. A missing or malformed prefix answers 400 with the
  reason gRPC gives (§2).
- The list requests are empty. QUIC alone pages the two lists with
  `offset` / `limit`: the default limit is 100 and the cap is 1000
  (`gatewayDefaultLimit`, `gatewayMaxLimit`). The SDK's QUIC client pages until
  it holds the reply's `total`, so the SDK returns the whole list on every
  transport. The pages are separate reads, so a list that changes while it is
  paged can repeat or miss an entry.
- The QUIC announce frame can also carry `local_pref`, `med`, `communities`
  and `labels`. Each is refused with `ErrBGPAttributeUnsupported`, answered as
  invalid argument.

## 2. Behaviour on main

`platformd` holds no speaker. The five methods answer from gatewayd's
`routing` process, which runs the transit speaker. `platformd` dials that
process over its local socket, `routing.sock`, in the directory of the socket
that `sdn.gateway.datapath-socket` names
([gateway user guide](../gateway/user.md)). The caller's permission is checked
before `platformd` makes the call.

A method that has no speaker to answer from is refused. All three refusals are
gRPC Unavailable and REST 503; the `reason` of the gRPC `ErrorInfo` detail and
the text tell them apart:

| Case | gRPC message | `ErrorInfo` reason | Daemon REST text |
|---|---|---|---|
| The gateway has no `bgp:` section, or `platformd` names no gateway socket | "BGP speaker not configured on this node" | `SERVICE_NOT_CONFIGURED` | "gateway feature not configured: bgp" |
| The speaker is configured and stopped | "the configured BGP speaker is not running", with the cause when it is known | `BGP_SPEAKER_STOPPED` | "BGP is unavailable: " and the gRPC message |
| The routing process cannot be reached | "the gateway's routing process did not answer: " and the cause | `BGP_ROUTING_UNREACHABLE` | "BGP is unavailable: " and the gRPC message |

The mapping is `bgpErrToGRPC` for gRPC and `gatewayBGPRESTError` for the
daemon's REST listener. When the routing process does not answer, `platformd`
asks gatewayd's supervisor, on `supervisor.sock` in the same directory, whether
the gateway has BGP at all, so a gateway without it is not reported as
unreachable. A process that accepts the call and does not answer within ten
seconds counts as unreachable.

`platformd` uses either socket only while the owner of its directory, the
supervisor, owns it too. On every connection to `supervisor.sock` it asks the
kernel which path the listener bound and which capabilities it holds, and
refuses one that bound another path, or that lacks `CAP_SETPCAP`, which the
supervisor needs and no process it starts keeps (`ipc.DialSupervised`). The
directory of `sdn.gateway.datapath-socket` therefore has to be spelled as
gatewayd's `runtime-dir` is, and gatewayd has to run in `platformd`'s PID
namespace or one below it. On every connection to `routing.sock` it also compares
the listening process with the routing process that the supervisor names on
`supervisor.sock` at that moment, and refuses any other. The kernel processes
share the supervisor's user ID, so a listener under that ID is refused as well
(`ipc.DialRouting`). `process.user` therefore has to be an
account other than the supervisor's: with the same one, every BGP verb answers
that the routing process cannot be reached.

`platformd` takes at most 32 MiB of peers or prefixes from the routing process
and at most 131072 of them in one list (`maxListBytes` and `maxListEntries`,
`pkg/sdn/gateway/ipc/services_bgp.go`). An entry the routing process writes
takes more than 256 bytes, so its own lists reach the byte limit first; the
entry limit bounds the memory a hostile list takes. A longer list is
refused with gRPC ResourceExhausted, REST 429 and QUIC
`StatusResourceExhausted`, and the stream is ended.

Only the anycast controller announces and withdraws the `anycast:` prefix. An
announcement that overlaps it, and a withdrawal of exactly that prefix, are
refused with gRPC FailedPrecondition, REST 409 and QUIC `StatusInvalidRequest`.

The two write methods validate their arguments first:

| Method | Checks, in order |
|---|---|
| `AnnouncePrefix` | `prefix` empty → InvalidArgument "prefix is required"; unparsable → InvalidArgument "invalid prefix"; bad `next_hop` → InvalidArgument "invalid next_hop"; then the three refusals above |
| `WithdrawPrefix` | `prefix` empty → InvalidArgument "prefix is required"; unparsable → InvalidArgument "invalid prefix"; then the three refusals above |

`AnnouncePrefix` without a `next_hop` announces the gateway's own address of
each session as the next hop. `ListAnnouncedPrefixes` lists the prefixes the
speaker originates, IPv4 and then IPv6. Routes learned from a peer are not in
it.

A gateway's BGP state is read through the gateway snapshot
([cli.md §2](cli.md#2-platformctl-sdn-gateway-snapshot)).

## 3. What the API does not cover

- The overlay EVPN speaker: no method reads its sessions or routes.
- Peer management: there is no add, delete, reset, enable or disable.
- The anycast prefix: it is originated and withdrawn by the gateway itself
  ([architecture.md §4](architecture.md#4-routes-it-originates)).
- The config sections. They are part of the gateway config
  ([engineering.md §5](engineering.md#5-configuration)).
