# Object storage — Engineering

> **Status: NORMATIVE** · Scope: `pkg/appservices/objectstorage.go`, `pkg/api/daemon/objectstorage_grpc_service.go` and the embedded object store's configuration · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. Layers

| Layer | Code | Does |
|---|---|---|
| Transports | `pkg/api/rest/app_service_handlers.go`, `pkg/api/daemon/quic_app_services.go`, `pkg/api/mcp/app_service_tools.go`, the gRPC registration | Decode a request, check the scope, call the server below |
| gRPC server | `ObjectStorageGRPCService` (`pkg/api/daemon/objectstorage_grpc_service.go`) | Convert between `platform.v1` messages and SDK types, map errors |
| Service | `appservices.ObjectStorageService` (`pkg/appservices/objectstorage.go`) | Validate, find the SDK client, call it, wrap its error |
| Store | the go-quicbaas SDK's `objectstorage.Client` | Store the objects |

`newAppServiceServers` (`pkg/api/daemon/app_services.go`) builds one
`ObjectStorageGRPCService`. The gRPC and Unix servers, REST, QUIC, MCP and the
embedded transport all call that instance.

## 2. Exported surface

### `pkg/appservices`

```go
type Resolver[C any] func() C

func NewObjectStorageService(resolver Resolver[objectstorage.Client]) *ObjectStorageService
```

| Method | SDK call |
|---|---|
| `Put` | store an object |
| `Get` | read an object |
| `Delete` | remove an object |
| `Head` | read an object's metadata |
| `List` | list by key prefix |
| `Copy` | copy an object |
| `ListByTag` | list by tag |
| `ListByTenant` | list a tenant's objects |

### `pkg/api/daemon`

| Name | Purpose |
|---|---|
| `ObjectStorageGRPCService` | Implements `platform.v1.ObjectStorageService` |
| `NewObjectStorageGRPCService(logger, service)` | Constructor. A nil `service` is allowed; every call then answers `UNAVAILABLE` |
| `(*Daemon).AppServiceRESTServers` | Gives the web server the same instances |

## 3. Invariants

- **The SDK client is resolved on every call.** The data plane starts after the
  API servers, so a client taken at construction would stay nil. A call made
  before the start gets `ErrNotConfigured`, and a later call works.
- **Validation runs before the client is resolved.** An invalid request gets
  the same answer whether or not the store is up.
- **A nil request is refused**, never passed on.
- **One instance serves every transport.** Validation and error mapping are
  written once.
- **An absent service is a nil interface**, not a typed nil pointer.
  `restServers()` and `mcpServers()` keep this, so a nil check in a transport is
  reliable.
- **A policy is sent only when the caller sent one.** The converters return nil
  for a missing message.
- **The SDK reports times in nanoseconds, the API in milliseconds.**
  `nanosToMillis` converts them. `retention_policy.delete_after` is in Unix
  seconds and is passed on unchanged.

## 4. Validation

| Field | Rule | Operations |
|---|---|---|
| object keys | not empty | `Put`, `Get`, `Delete`, `Head`, `Copy` |
| target backend | not empty | `Put`, `Copy` |
| limit | not negative | `List`, `ListByTag`, `ListByTenant` |
| replication mode | empty, `sync`, `async` or `quorum` | `Put` |
| tag name | not empty | `ListByTag` |
| tenant | not empty | `ListByTenant` |

The key's form and the content are checked by the store, not here.

## 5. Errors

| Type (`pkg/appservices/errors.go`) | Raised when | gRPC code |
|---|---|---|
| `ErrInvalidArgument{Service, Field, Reason}` | A rule of §4 is broken | `INVALID_ARGUMENT` |
| `ErrNotConfigured{Service}` | The resolver or its client is nil, or the SDK does not know the method | `UNAVAILABLE`, reason `SERVICE_NOT_CONFIGURED` |
| `ErrCallFailed{Service, Op, Cause}` | The SDK call failed; `Unwrap` gives the cause | From the cause, else `INTERNAL` |

`appServiceStatus` does the mapping; [api.md §4](api.md#4-errors) has the full
order. On the embedded data plane the cause is the store's own error type, which
the mapping does not recognise, so a missing object, a refused key and an
exceeded quota are all `INTERNAL`. Do not test for `NOT_FOUND` in a caller; use
`Head` and read `exists`.

## 6. Configuration and persistence

`ToQuicBaaSConfig` (`pkg/storage/quicbaas/config.go`) always enables object
storage on the embedded data plane, with one local backend named `default`.

| What | Where |
|---|---|
| Content | `<quicbaas.data-dir>/objectstorage` |
| Catalog: keys, metadata, tags, policies | `<quicbaas.data-dir>/catalog` |

There is no setting for the backend, the replication or the size of an object.
Object storage needs `quicbaas.transport: embedded`, which is the default. The
pinned go-quicbaas SDK carries it on no other transport, so with `unix`, `grpc`,
`rest` or `quic` every object storage call fails.

Behaviour of the embedded store that callers depend on:

| Behaviour | Detail |
|---|---|
| Checksum | SHA-256. If the caller sends one, it is compared |
| Put to an existing key | Replaces the object; `version` stays 1; the content of the replaced object stays on disk |
| Copy to an existing key | Refused unless `overwrite` is set |
| List limits | 100 when `limit` is 0, at most 1000 |
| `ListObjects` | Sets `has_more`, returns no cursor, ignores `cursor` |
| `delete_after` | Checked at start and every hour |
| Other policy fields | Stored, not acted on ([api.md §10](api.md#10-limits-of-the-pinned-sdk)) |

An object is held in memory as a whole on every layer. There is no streaming.

## 7. Observability

- `appServiceError` logs a failed call only when it maps to `INTERNAL`, as
  `<operation> failed`, for example `object storage put failed`. A refused
  request is not logged there.
- The store keeps counters under the prefix `quicbaas_objectstorage_`, in the
  data plane's own registry. `platformd` has no endpoint that serves them.

## 8. Tests

| File | Covers |
|---|---|
| `pkg/appservices/objectstorage_test.go` | Every operation reaches the SDK; the rules of §4; the errors of §5 |
| `pkg/api/daemon/objectstorage_grpc_service_test.go` | Message conversion, policies, times, a nil service |
| `pkg/api/daemon/app_services_test.go`, `rest_app_services_test.go`, `quic_app_services_test.go`, `mcp_app_services_test.go`, `embedded_app_services_test.go` in the same folder | The service on each transport |
| `pkg/api/daemon/app_services_embedded_test.go` | `TestObjectStorage_EmbeddedSDKRoundTrip`: a round trip through a real embedded data plane. Needs the build tag `raft` |
| `pkg/cli/commands/appsvc/objectstorage_test.go` | The CLI verbs |

To test a caller, pass `NewObjectStorageService` a resolver that returns a fake
`objectstorage.Client`.

## 9. Adding an operation

1. Add the RPC to `pkg/api/grpc/proto/objectstorage.proto` and generate.
2. Add the method to `ObjectStorageService`, with its validation.
3. Add the conversion to `ObjectStorageGRPCService`.
4. Give it a scope in `pkg/api/grpc/method_permissions.go`.
5. Carry it on REST, QUIC and MCP, with the same scope in each catalog of
   [api.md §3](api.md#3-permissions-and-required-fields).
6. Add the CLI verb, and the rows in [api.md](api.md) and [cli.md](cli.md).
