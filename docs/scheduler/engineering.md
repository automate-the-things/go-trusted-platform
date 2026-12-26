# Scheduler service — Engineering

> **Status: NORMATIVE** · Scope: `pkg/appservices/scheduler.go` and `pkg/api/daemon/scheduler_grpc_service.go` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [engineering.md](engineering.md) · [user.md](user.md).

---

## 1. Layers

| Layer | Code | Does |
|---|---|---|
| Transports | `pkg/api/rest/app_service_handlers.go`, `pkg/api/daemon/quic_app_services.go`, `pkg/api/mcp/app_service_tools.go`, the gRPC registration | Decode a request, check the scope, call the server below |
| gRPC server | `SchedulerGRPCService` (`pkg/api/daemon/scheduler_grpc_service.go`) | Convert between `platform.v1` messages and SDK types, map errors |
| Service | `appservices.SchedulerService` (`pkg/appservices/scheduler.go`) | Validate, find the SDK client, call it, wrap its error |
| Data plane | the go-quicbaas SDK's `scheduler.Client` | Keep the jobs and run them |

`newAppServiceServers` (`pkg/api/daemon/app_services.go`) builds one
`SchedulerGRPCService`. The gRPC and Unix servers, REST, QUIC, MCP and the embedded
transport all call that instance. Routes, opcodes, tools, scopes and wire rules
are in [../sdk/api.md](../sdk/api.md#35-application-services-on-platformd).

## 2. Exported surface

### `pkg/appservices`

```go
type Resolver[C any] func() C

func NewSchedulerService(resolver Resolver[scheduler.Client]) *SchedulerService
```

| Method | SDK call |
|---|---|
| `CreateJob` | `CreateJob` |
| `GetJob` | `GetJob` |
| `UpdateJob` | `UpdateJob` |
| `DeleteJob` | `DeleteJob` |
| `ListJobs` | `ListJobs` |
| `TriggerJob` | `TriggerJob` |
| `PauseJob` | `PauseJob` |
| `ResumeJob` | `ResumeJob` |
| `CancelJob` | `CancelJob` |
| `JobHistory` | `GetJobHistory` |
| `Status` | `GetStatus` |

### `pkg/api/daemon`

| Name | Purpose |
|---|---|
| `SchedulerGRPCService` | Implements `platform.v1.SchedulerService` |
| `NewSchedulerGRPCService(logger, service)` | Constructor. A nil `service` is allowed; every call then answers `UNAVAILABLE` |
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
- **Job and execution IDs are decimal strings on the wire** and `uint64` below
  it. `parseSchedulerID` converts them and refuses anything else.
- **Nil list and history options mean no filter**, not an error.

## 4. Validation

| Field | Rule | Operations |
|---|---|---|
| request | not nil | `CreateJob`, `UpdateJob` |
| name | not empty | `CreateJob` |
| job type | one-shot, recurring or delayed | `CreateJob` |
| schedule | not empty for a recurring job; the expression is not parsed here | `CreateJob` |
| delay | positive for a delayed job | `CreateJob` |
| owner type | system, tenant or delegated | `CreateJob` |
| delay, max retries, timeout | not negative | `CreateJob`, `UpdateJob` |
| limit, offset | not negative | `ListJobs`, `JobHistory` |
| end time | not before the start time | `JobHistory` |

## 5. Errors

| Type (`pkg/appservices/errors.go`) | Raised when | gRPC code |
|---|---|---|
| `ErrInvalidArgument{Service, Field, Reason}` | A rule of §4 is broken | `INVALID_ARGUMENT` |
| `ErrNotConfigured{Service}` | The resolver or its client is nil, or the SDK does not know the method | `UNAVAILABLE`, reason `SERVICE_NOT_CONFIGURED` |
| `ErrCallFailed{Service, Op, Cause}` | The SDK call failed; `Unwrap` gives the cause | From the cause, else `INTERNAL` |

`appServiceStatus` does the mapping. `barrier.SDKCode` translates a typed SDK
error, a gRPC status keeps its code, and a cancelled or expired context keeps
its own. `Op` is one of `create job`, `get job`, `update job`, `delete job`, `list jobs`, `trigger job`,
`pause job`, `resume job`, `cancel job`, `job history` and `status`.

## 6. Data plane

With the pinned `sdk/go v0.12.0-alpha` no data plane completes a scheduler call:

| `quicbaas.transport` | What happens |
|---|---|
| `embedded` | There are no scheduler handlers. The answer is `ErrNotConfigured` |
| `unix`, `grpc` | The SDK's gRPC transport has no scheduler mapping. The call fails as `ErrCallFailed` |
| `rest`, `quic` | The SDK's REST mapping does not fill the job ID into the path, and its reply is not the type the client expects. The call fails as `ErrCallFailed`; `CreateJob` can reach the remote server first |

The `platform.v1` job message has no field for the handler or the node affinity,
so `GetJob` and `ListJobs` do not return them.

## 7. Observability

`appServiceError` logs a failed call only when it maps to `INTERNAL`, as
`<operation> failed`. A refused request is not logged there.

## 8. Tests

| File | Covers |
|---|---|
| `pkg/appservices/scheduler_test.go` | Every operation reaches the SDK; the rules of §4; the errors of §5 |
| `pkg/api/daemon/app_services_test.go`, `rest_app_services_test.go`, `quic_app_services_test.go`, `mcp_app_services_test.go`, `embedded_app_services_test.go` in the same folder | The service on each transport |
| `pkg/api/daemon/app_services_embedded_test.go` | `TestAppServices_EmbeddedSDK`: the answer on a real embedded data plane. Needs the build tag `raft` |
| `pkg/cli/commands/appsvc/appsvc_test.go` | The CLI verbs |

To test a caller, pass `NewSchedulerService` a resolver that returns a fake
`scheduler.Client`.

## 9. Adding an operation

1. Add the RPC to `pkg/api/grpc/proto/scheduler.proto` and generate.
2. Add the method to `SchedulerService`, with its validation.
3. Add the conversion to `SchedulerGRPCService`.
4. Give it a scope in `pkg/api/grpc/method_permissions.go`.
5. Carry it on REST, QUIC and MCP, with the same scope in each.
6. Add the CLI verb, and the rows in
   [../sdk/api.md](../sdk/api.md#35-application-services-on-platformd) and
   [../sdk/cli.md](../sdk/cli.md).
