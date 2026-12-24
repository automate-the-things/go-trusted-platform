# Cache service — Engineering

> **Status: NORMATIVE** · Scope: `pkg/appservices/cache.go` and `pkg/api/daemon/cache_grpc_service.go` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [engineering.md](engineering.md) · [user.md](user.md).

---

## 1. Layers

| Layer | Code | Does |
|---|---|---|
| Transports | `pkg/api/rest/app_service_handlers.go`, `pkg/api/daemon/quic_app_services.go`, `pkg/api/mcp/app_service_tools.go`, the gRPC registration | Decode a request, check the scope, call the server below |
| gRPC server | `CacheGRPCService` (`pkg/api/daemon/cache_grpc_service.go`) | Convert between `platform.v1` messages and SDK types, map errors |
| Service | `appservices.CacheService` (`pkg/appservices/cache.go`) | Validate, find the SDK client, call it, wrap its error |
| Data plane | the go-quicbaas SDK's `cache.Client` | Report on the cache, change it, clear it |

`newAppServiceServers` (`pkg/api/daemon/app_services.go`) builds one
`CacheGRPCService`. The gRPC and Unix servers, REST, QUIC, MCP and the embedded
transport all call that instance. Routes, opcodes, tools, scopes and wire rules
are in [../sdk/api.md](../sdk/api.md#35-application-services-on-platformd).

## 2. Exported surface

### `pkg/appservices`

```go
type Resolver[C any] func() C

func NewCacheService(resolver Resolver[cache.Client]) *CacheService
```

| Method | SDK call |
|---|---|
| `Stats` | `GetCacheStats` |
| `Clear` | `ClearCache` |
| `Config` | `GetCacheConfig` |
| `UpdateConfig` | `UpdateCacheConfig` |

### `pkg/api/daemon`

| Name | Purpose |
|---|---|
| `CacheGRPCService` | Implements `platform.v1.CacheService` |
| `NewCacheGRPCService(logger, service)` | Constructor. A nil `service` is allowed; every call then answers `UNAVAILABLE` |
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
- **An update carries only the fields the caller set.** The proto fields are
  optional, so an explicit zero differs from an absent field.

## 4. Validation

| Field | Rule | Operations |
|---|---|---|
| entity type, all | exactly one of them | `Clear` |
| update | at least one field is set | `UpdateConfig` |
| `l1_size`, `l1_ttl`, `cleanup_interval` | not negative | `UpdateConfig` |

## 5. Errors

| Type (`pkg/appservices/errors.go`) | Raised when | gRPC code |
|---|---|---|
| `ErrInvalidArgument{Service, Field, Reason}` | A rule of §4 is broken | `INVALID_ARGUMENT` |
| `ErrNotConfigured{Service}` | The resolver or its client is nil, or the SDK does not know the method | `UNAVAILABLE`, reason `SERVICE_NOT_CONFIGURED` |
| `ErrCallFailed{Service, Op, Cause}` | The SDK call failed; `Unwrap` gives the cause | From the cause, else `INTERNAL` |

`appServiceStatus` does the mapping. `barrier.SDKCode` translates a typed SDK
error, a gRPC status keeps its code, and a cancelled or expired context keeps
its own. `Op` is one of `stats`, `clear`, `get config` and `update config`.

## 6. Data plane

With the pinned `sdk/go v0.12.0-alpha` no data plane completes a cache call:

| `quicbaas.transport` | What happens |
|---|---|
| `embedded` | The handlers are keyed `GetStats`, `Clear`, `GetConfig` and `UpdateConfig`; the SDK client sends `GetCacheStats`, `ClearCache`, `GetCacheConfig` and `UpdateCacheConfig`. The answer is `ErrNotConfigured` |
| `unix`, `grpc` | The SDK's gRPC transport has no cache mapping. The call fails as `ErrCallFailed` |
| `rest`, `quic` | The SDK's REST mapping uses the same short names, so the client's calls do not reach the cache routes. The call fails as `ErrCallFailed` |

## 7. Observability

`appServiceError` logs a failed call only when it maps to `INTERNAL`, as
`<operation> failed`. A refused request is not logged there.

## 8. Tests

| File | Covers |
|---|---|
| `pkg/appservices/cache_test.go` | Every operation reaches the SDK; the rules of §4; the errors of §5 |
| `pkg/api/daemon/app_services_test.go`, `rest_app_services_test.go`, `quic_app_services_test.go`, `mcp_app_services_test.go`, `embedded_app_services_test.go` in the same folder | The service on each transport |
| `pkg/api/daemon/app_services_embedded_test.go` | `TestAppServices_EmbeddedSDK`: the answer on a real embedded data plane. Needs the build tag `raft` |
| `pkg/cli/commands/appsvc/appsvc_test.go` | The CLI verbs |

To test a caller, pass `NewCacheService` a resolver that returns a fake
`cache.Client`.

## 9. Adding an operation

1. Add the RPC to `pkg/api/grpc/proto/cache.proto` and generate.
2. Add the method to `CacheService`, with its validation.
3. Add the conversion to `CacheGRPCService`.
4. Give it a scope in `pkg/api/grpc/method_permissions.go`.
5. Carry it on REST, QUIC and MCP, with the same scope in each.
6. Add the CLI verb, and the rows in
   [../sdk/api.md](../sdk/api.md#35-application-services-on-platformd) and
   [../sdk/cli.md](../sdk/cli.md).
