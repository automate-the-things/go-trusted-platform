# Object storage — Architecture

> **Status: NORMATIVE** · Scope: the platform's object storage service · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## The problem

Applications on the platform need to keep whole files, find them by prefix, tag
or tenant, and reach them over the transport they already use. The go-quicbaas
data plane inside `platformd` has an object store. What is missing without this
feature is a platform API for it, with platform scopes and one set of errors.

## The shape chosen

**One service over the data plane's object store; no store of the platform's
own.** `platformd` builds one `ObjectStorageGRPCService`, and every transport
calls it. That instance calls `appservices.ObjectStorageService`, which calls
the go-quicbaas SDK's `objectstorage.Client`.

```
platformctl objectstorage     applications
          |                        |
          v                        v
 gRPC  Unix  REST  QUIC  MCP  Embedded       decode; all but Embedded check the scope
          |
          v
 ObjectStorageGRPCService                    convert messages, map errors
          |
          v
 appservices.ObjectStorageService            validate, find the SDK client
          |
          v
 go-quicbaas SDK, objectstorage.Client
          |
          v
 embedded data plane                         content and catalog on disk
```

Embedded calls run in the daemon's own process. Every other transport
checks the caller's scope before it calls the service.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **An object store in the platform** | The data plane has one. A second store would need its own persistence, backup and tests. |
| **A handler per transport that calls the SDK** | Validation and errors would drift apart between transports. |
| **Taking the SDK client once, at construction** | The data plane starts after the API servers, so the client would stay nil. It is looked up on every call. |
| **Choosing a backend when the caller names none** | The store has no primary backend. The service refuses the request and names the field instead of guessing. |

## Component boundaries

| Piece | Location | Owner |
|---|---|---|
| Object store, backends, catalog | go-quicbaas | **not this repo** |
| Validation and SDK calls | `pkg/appservices/objectstorage.go` | this repo |
| gRPC server, message conversion | `pkg/api/daemon/objectstorage_grpc_service.go` | this repo |
| Construction, error mapping | `pkg/api/daemon/app_services.go` | this repo |
| REST routes | `pkg/api/rest/app_service_handlers.go`, mounted by the daemon and by the webservice | this repo |
| QUIC handlers | `pkg/api/daemon/quic_app_services.go` | this repo |
| MCP tools | `pkg/api/mcp/app_service_tools.go` | this repo |
| CLI | `pkg/cli/commands/appsvc/` | this repo |
| Configuration of the embedded store | `ToQuicBaaSConfig` (`pkg/storage/quicbaas/config.go`) | this repo |

## Trust boundaries

1. **Caller → transport.** Every transport except Embedded requires
   `objectstorage:read`, `objectstorage:write` or `objectstorage:delete`, the
   same scope for an operation on each ([api.md §3](api.md#3-permissions-and-required-fields)).
   The webservice's routes also require the admin role.
2. **Transport → service.** A request is validated before the store is looked
   up, so an invalid request never reaches the store.
3. **Service → data plane.** The call stays inside the `platformd` process.

## Data flow — storing an object

1. The transport decodes the request and, except Embedded, checks the scope.
2. `ObjectStorageGRPCService` converts it to the SDK's type.
3. `ObjectStorageService` checks the key, the target backend and the replication
   mode, and looks up the SDK client. A node whose data plane has not started
   answers `UNAVAILABLE`.
4. The store writes the content to the named backend and the key, metadata, tags
   and policies to its catalog.
5. The reply, or the mapped error, goes back the same way.

## Where the data is

The embedded data plane has one backend, `default`, of type `local`. The content
is under `<quicbaas.data-dir>/objectstorage`, and the catalog is under
`<quicbaas.data-dir>/catalog`. A backup needs both.

Object storage works only with the embedded data plane
(`quicbaas.transport: embedded`, the default). The pinned SDK does not carry it
to a remote quicbaas server.

## What this feature deliberately does not do

- **It keeps no object store of its own**, and does not work around limits of
  the pinned SDK ([api.md §10](api.md#10-limits-of-the-pinned-sdk)).
- **It serves no bucket and no multipart upload.** The SDK has no call for them.
- **It does not stream.** An object is held in memory as a whole, and the
  transport's message size bounds it.
- **It does not act on policies.** It passes them to the store. The embedded
  store acts on `retention_policy.delete_after` only.

## Related

[engineering.md](engineering.md) · [api.md](api.md) · [cli.md](cli.md) ·
[user.md](user.md) · [SDK API](../sdk/api.md) ·
[Backup and restore](../operations/backup-restore.md)
