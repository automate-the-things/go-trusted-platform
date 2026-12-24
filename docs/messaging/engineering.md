# Messaging service — Engineering

> **Status: NORMATIVE** · Scope: `pkg/appservices/messaging.go` and `pkg/api/daemon/messaging_grpc_service.go` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [engineering.md](engineering.md) · [user.md](user.md).

---

## 1. Layers

| Layer | Code | Does |
|---|---|---|
| Transports | `pkg/api/rest/app_service_handlers.go`, `pkg/api/daemon/quic_app_services.go`, `pkg/api/mcp/app_service_tools.go`, the gRPC registration | Decode a request, check the scope, call the server below |
| gRPC server | `MessagingGRPCService` (`pkg/api/daemon/messaging_grpc_service.go`) | Convert between `platform.v1` messages and SDK types, map errors |
| Service | `appservices.MessagingService` (`pkg/appservices/messaging.go`) | Validate, find the SDK client, call it, wrap its error |
| Data plane | the go-quicbaas SDK's `messaging.Client` | Keep the channels and deliver messages |

`newAppServiceServers` (`pkg/api/daemon/app_services.go`) builds one
`MessagingGRPCService`. The gRPC and Unix servers, REST, QUIC, MCP and the embedded
transport all call that instance. Routes, opcodes, tools, scopes and wire rules
are in [../sdk/api.md](../sdk/api.md#35-application-services-on-platformd).

## 2. Exported surface

### `pkg/appservices`

```go
type Resolver[C any] func() C

func NewMessagingService(resolver Resolver[messaging.Client]) *MessagingService
```

| Method | SDK call |
|---|---|
| `CreateChannel` | `CreateChannel` |
| `DeleteChannel` | `DeleteChannel` |
| `GetChannel` | `GetChannel` |
| `ListChannels` | `ListChannels` |
| `Publish` | `Publish` |
| `Stats` | `GetStats` |
| `DedupStats` | `GetDedupStats` |
| `ChannelStats` | `GetChannelStats` |

### `pkg/api/daemon`

| Name | Purpose |
|---|---|
| `MessagingGRPCService` | Implements `platform.v1.MessagingService` |
| `NewMessagingGRPCService(logger, service)` | Constructor. A nil `service` is allowed; every call then answers `UNAVAILABLE` |
| `(*Daemon).AppServiceRESTServers` | Gives the web server the same instances |

## 3. Invariants

- **The SDK client is resolved on every call.** The data plane starts after the
  API servers, so a client taken at construction would stay nil.
- **Validation runs before the client is resolved.** An invalid request gets
  the same answer whether or not the data plane serves the service.
- **One instance serves every transport.** Validation and error mapping are
  written once.
- **An absent service is a nil interface**, not a typed nil pointer.
  `restServers()` and `mcpServers()` keep this, so a nil check in a transport is
  reliable.
- **Subscriptions stay out.** The SDK's `Subscribe`, `Unsubscribe`,
  `WatchChannel` and `PublishDelta` act on the session or the values of the
  calling process, so they have no meaning for a remote caller of `platformd`.

## 4. Validation

| Field | Rule | Operations |
|---|---|---|
| request | not nil | `CreateChannel`, `Publish` |
| channel name | not empty | `CreateChannel`, `DeleteChannel`, `GetChannel`, `Publish`, `ChannelStats` |
| codec | empty, `json`, `msgpack` or `protobuf` | `CreateChannel`, `Publish` |
| max history, buffer size, max subscribers, TTL | not negative | `CreateChannel` |

## 5. Errors

| Type (`pkg/appservices/errors.go`) | Raised when | gRPC code |
|---|---|---|
| `ErrInvalidArgument{Service, Field, Reason}` | A rule of §4 is broken | `INVALID_ARGUMENT` |
| `ErrNotConfigured{Service}` | The resolver or its client is nil, or the SDK does not know the method | `UNAVAILABLE`, reason `SERVICE_NOT_CONFIGURED` |
| `ErrCallFailed{Service, Op, Cause}` | The SDK call failed; `Unwrap` gives the cause | From the cause, else `INTERNAL` |

`appServiceStatus` does the mapping. `barrier.SDKCode` translates a typed SDK
error, a gRPC status keeps its code, and a cancelled or expired context keeps
its own. `Op` is one of `create channel`, `delete channel`, `get channel`, `list channels`, `publish`,
`stats`, `dedup stats` and `channel stats`.

## 6. Data plane

With the pinned `sdk/go v0.12.0-alpha`:

| `quicbaas.transport` | What happens |
|---|---|
| `rest`, `quic` | The SDK maps every operation to the remote server's REST routes. `GetDedupStats` sends no channel and the route needs one, so it is refused |
| `embedded` | There are no messaging handlers. The answer is `ErrNotConfigured` |
| `unix`, `grpc` | The SDK's gRPC transport has no messaging mapping. The call fails as `ErrCallFailed` |

What the SDK's REST mapping does to the values:

| Value | On the way |
|---|---|
| Payload | Valid JSON is sent as it is; other bytes as a base64 JSON string; an empty payload as `null` |
| TTL | Whole seconds; the rest is cut off |
| Channel creation time | Whole seconds |
| `messages_in_history` | Not in the reply; always 0 |
| Subscriber limit | Not in the channel reply |

## 7. Observability

`appServiceError` logs a failed call only when it maps to `INTERNAL`, as
`<operation> failed`. A refused request is not logged there.

## 8. Tests

| File | Covers |
|---|---|
| `pkg/appservices/messaging_test.go` | Every operation reaches the SDK; the rules of §4; the errors of §5 |
| `pkg/api/daemon/app_services_test.go`, `rest_app_services_test.go`, `quic_app_services_test.go`, `mcp_app_services_test.go`, `embedded_app_services_test.go` in the same folder | The service on each transport |
| `pkg/api/daemon/app_services_embedded_test.go` | `TestAppServices_EmbeddedSDK`: the answer on a real embedded data plane. Needs the build tag `raft` |
| `pkg/cli/commands/appsvc/appsvc_test.go` | The CLI verbs |

To test a caller, pass `NewMessagingService` a resolver that returns a fake
`messaging.Client`.

## 9. Adding an operation

1. Add the RPC to `pkg/api/grpc/proto/messaging.proto` and generate.
2. Add the method to `MessagingService`, with its validation.
3. Add the conversion to `MessagingGRPCService`.
4. Give it a scope in `pkg/api/grpc/method_permissions.go`.
5. Carry it on REST, QUIC and MCP, with the same scope in each.
6. Add the CLI verb, and the rows in
   [../sdk/api.md](../sdk/api.md#35-application-services-on-platformd) and
   [../sdk/cli.md](../sdk/cli.md).
