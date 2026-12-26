# Object storage — API

> **Status: NORMATIVE** · Scope: the object storage service on every transport · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> One row per operation across all six transports. An operation a transport
> does not carry is written `MISSING — docs/13 G<n>`, never omitted. There is
> no such gap today.

---

## 1. The service

platformd serves `platform.v1.ObjectStorageService`
(`pkg/api/grpc/proto/objectstorage.proto`) over the object store of the
go-quicbaas data plane it is composed with. It is one of the four application
services on platformd
([../sdk/api.md §3.5](../sdk/api.md#35-application-services-on-platformd)).

One implementation backs every transport. `ObjectStorageGRPCService`
(`pkg/api/daemon/objectstorage_grpc_service.go`) calls
`appservices.ObjectStorageService` (`pkg/appservices/objectstorage.go`), and
only that layer calls the SDK's `ObjectStorage()` client. Validation and error
mapping are therefore the same on every transport.

An object key has the form `namespace:path`, for example
`docs:reports/a.txt`.

## 2. Operations

| Operation | Embedded | Unix | gRPC | REST (under `/api/v1/object-storage`) | QUIC (`0x60` + sub-opcode) | MCP tool |
|---|---|---|---|---|---|---|
| **Put an object** | `PutObject` | `PutObject` | `PutObject` | `POST /objects` | `0x01` `ObjectStorageSubPutObject` | `objectstorage_put` |
| **Get an object** | `GetObject` | `GetObject` | `GetObject` | `GET /object` | `0x02` `ObjectStorageSubGetObject` | `objectstorage_get` |
| **Delete an object** | `DeleteObject` | `DeleteObject` | `DeleteObject` | `DELETE /object` | `0x03` `ObjectStorageSubDeleteObject` | `objectstorage_delete` |
| **Read object metadata** | `HeadObject` | `HeadObject` | `HeadObject` | `GET /object/metadata` | `0x04` `ObjectStorageSubHeadObject` | `objectstorage_head` |
| **List objects by prefix** | `ListObjects` | `ListObjects` | `ListObjects` | `GET /objects` | `0x05` `ObjectStorageSubListObjects` | `objectstorage_list` |
| **Copy an object** | `CopyObject` | `CopyObject` | `CopyObject` | `POST /objects/copy` | `0x06` `ObjectStorageSubCopyObject` | `objectstorage_copy` |
| **List objects by tag** | `ListObjectsByTag` | `ListObjectsByTag` | `ListObjectsByTag` | `GET /objects/by-tag` | `0x07` `ObjectStorageSubListObjectsByTag` | `objectstorage_list_by_tag` |
| **List a tenant's objects** | `ListTenantObjects` | `ListTenantObjects` | `ListTenantObjects` | `GET /tenants/{tenant_id}/objects` | `0x08` `ObjectStorageSubListTenantObjects` | `objectstorage_list_tenant` |

The CLI verbs are in [cli.md](cli.md).

## 3. Permissions and required fields

Every transport except Embedded requires the same scope for an operation. The
catalogs are `pkg/api/grpc/method_permissions.go`,
`pkg/api/quic/opcode_permissions.go`, `pkg/api/mcp/app_service_tools.go` and
`pkg/api/rest/app_service_handlers.go`. An embedded call runs in the daemon's
own process and presents no token.

| Operation | Scope | Required fields | Reply |
|---|---|---|---|
| `PutObject` | `objectstorage:write` | `key`, `target_backend` | `PutObjectResponse` |
| `GetObject` | `objectstorage:read` | `key` | `GetObjectResponse` |
| `DeleteObject` | `objectstorage:delete` | `key` | `DeleteObjectResponse` |
| `HeadObject` | `objectstorage:read` | `key` | `HeadObjectResponse` |
| `ListObjects` | `objectstorage:read` | none | `ListObjectsResponse` |
| `CopyObject` | `objectstorage:write` | `source_key`, `destination_key`, `target_backend` | `CopyObjectResponse` |
| `ListObjectsByTag` | `objectstorage:read` | `tag_name` | `ListObjectsResponse` |
| `ListTenantObjects` | `objectstorage:read` | `tenant_id` | `ListObjectsResponse` |

Rules that hold on every transport:

- `limit` 0 uses the store's default. A negative `limit` is refused.
- To page, send the reply's `next_cursor` as `cursor` while `has_more` is true.
  `ListObjects` on the embedded data plane returns no `next_cursor`
  ([§10](#10-limits-of-the-pinned-sdk)).
- `replication_policy.mode` is empty, `sync`, `async` or `quorum`.
- A `replication_policy`, `archive_policy` or `retention_policy` carries its
  own `enabled` field.

## 4. Errors

`appServiceStatus` (`pkg/api/daemon/app_services.go`) gives the gRPC code. It
applies the first row that matches:

| Condition | gRPC code |
|---|---|
| The caller cancelled the call, or its deadline passed | `CANCELLED`, `DEADLINE_EXCEEDED` |
| The daemon has no object store | `UNAVAILABLE`, with an `ErrorInfo` whose reason is `SERVICE_NOT_CONFIGURED` and whose `service` is `objectstorage` |
| A field fails validation | `INVALID_ARGUMENT`, naming the field |
| The SDK returns a classified error | The code `barrier.SDKCode` gives it (`pkg/barrier/error_codes.go`) |
| The SDK returns a gRPC status other than `UNKNOWN` | That code |
| Anything else | `INTERNAL` |

A caller without the scope gets `PERMISSION_DENIED`. A caller that is not
authenticated gets `UNAUTHENTICATED`.

REST and QUIC translate the gRPC code:

| gRPC code | HTTP | QUIC status |
|---|---|---|
| `INVALID_ARGUMENT` | 400 | `StatusInvalidArgument` |
| `UNAUTHENTICATED` | 401 | `StatusUnauthorized` |
| `PERMISSION_DENIED` | 403 | `StatusPermissionDenied` |
| `NOT_FOUND` | 404 | `StatusNotFound` |
| `ALREADY_EXISTS` | 409 | `StatusAlreadyExists` |
| `FAILED_PRECONDITION` | 409 | `StatusFailedPrecondition` |
| `RESOURCE_EXHAUSTED` | 500 | `StatusResourceExhausted` |
| `UNIMPLEMENTED` | 501 | `StatusNotImplemented` |
| `UNAVAILABLE` | 503 | `StatusUnavailable` |
| `DEADLINE_EXCEEDED` | 504 | `StatusTimeout` |
| anything else | 500 (`ABORTED`: 409) | `StatusInternalError` |

## 5. gRPC and Unix

The gRPC server listens on TCP port 10443. The Unix transport is the same gRPC
service on the daemon's socket, `/run/platformd.sock` by default.

A message is limited to 4 MB in each direction: the daemon keeps grpc-go's
default receive limit, and the SDK client sets the same value for replies
(`DefaultMaxMessageSize`, `sdk/go/options.go`). This bounds the size of an
object on these two transports.

## 6. REST

The routes are mounted on the daemon's REST listener (port 8443) and on the
webservice listener. On the webservice listener a caller must also pass the
admin role gate.

| Route | Success | Input |
|---|---|---|
| `POST /objects` | 201 | Body: `PutObjectRequest` |
| `GET /object` | 200 | Query: `key`, `tenant_id`, `include_metadata` |
| `DELETE /object` | 200 | Query: `key`, `tenant_id` |
| `GET /object/metadata` | 200 | Query: `key`, `tenant_id` |
| `GET /objects` | 200 | Query: `prefix`, `tenant_id`, `limit`, `cursor`, `include_tags` |
| `POST /objects/copy` | 201 | Body: `CopyObjectRequest` |
| `GET /objects/by-tag` | 200 | Query: `tag_name`, `tag_value`, `tenant_id`, `limit`, `cursor` |
| `GET /tenants/{tenant_id}/objects` | 200 | Query: `limit`, `cursor`, `include_tags` |

- The key is a query parameter, so a key may contain `/`. URL-encode it.
- A body is protobuf JSON. `value` and `checksum` are base64. An unknown field
  is refused with 400.
- A query value that does not parse is refused with 400. If a parameter is
  repeated, the last value is used.
- A reply is protobuf JSON and includes unset fields. 64-bit integers are
  strings.
- An error body is `{"error": …, "code": …, "timestamp": …}`.

## 7. QUIC

| Property | Value |
|---|---|
| Port | 9444 (UDP) |
| Category opcode | `0x60` (`OpObjectStorageCategory`, `sdk/go/wire/quicwire/appservice_opcodes.go`) |
| Sub-opcodes | `0x01`–`0x08` (§2) |
| Request payload | the sub-opcode byte, then the `platform.v1` request in MessagePack |
| Reply payload | the `platform.v1` reply in MessagePack |
| Largest payload | 16 MiB (`MaxPayloadSize`, `sdk/go/wire/quicwire/protocol.go`) |
| Handlers | `objectStorageQUICHandlers` (`pkg/api/daemon/quic_app_services.go`) |

A request always carries a body, even when every field is unset.

These refusals come from the QUIC layer itself:

| Condition | Status |
|---|---|
| Empty payload (no sub-opcode) | `StatusInvalidRequest` |
| Unknown sub-opcode | `StatusPermissionDenied`: the authorization guard has no scope for it |
| A body that does not decode | `StatusInvalidRequest` |

The frame format is in [../daemon/api.md](../daemon/api.md).

## 8. MCP

The MCP server listens on port 9445. A tool's arguments are the request
message and its result is the reply message, both in protobuf JSON under the
proto field names.

- `value` and `checksum` are base64.
- An unset field is left out of the result.
- An argument the request does not declare is refused as `INVALID_ARGUMENT`.
- The caller's token may be sent in the `_token` or `accessToken` argument.

## 9. SDK

`platform.Client.ObjectStorage()` serves all eight operations on every
transport:

```go
reply, err := client.ObjectStorage().HeadObject(ctx, &platformv1.HeadObjectRequest{
    Key: "docs:reports/a.txt",
})
```

An embedded host serves the calls through `ServiceRegistry.ObjectStorage`,
which the daemon sets to the same service.

## 10. Limits of the pinned SDK

These limits come from go-quicbaas `sdk/go v0.12.0-alpha` and its server.
platformd does not work around them.

- **`target_backend` is required.** The go-quicbaas object store has no primary
  backend by default (`config.DefaultObjectStoreDefaults()`). platformd refuses
  a `PutObject` or `CopyObject` without `target_backend` with
  `INVALID_ARGUMENT`. The embedded data plane has one backend, named `default`,
  at `<data-dir>/objectstorage`.
- **A missing object is `INTERNAL` on the embedded data plane.** The embedded
  SDK transport returns the data plane's own error type, which
  `barrier.SDKCode` cannot classify.
- **`ListObjects` cannot be paged on the embedded data plane.** It sets
  `has_more`, leaves `next_cursor` empty and ignores `cursor`.
  `ListObjectsByTag` and `ListTenantObjects` page.
- **A list on the embedded data plane returns at most 1000 objects**, and 100
  when `limit` is 0.
- **Most policy fields are stored and not acted on.** On the embedded data plane
  `retention_days`, `max_versions`, `archive_policy` and `replication_policy`
  have no effect. `retention_policy.delete_after` works: the node looks for
  objects to remove at start and then every hour.
- **An empty `value` is refused**, with `INTERNAL` on the embedded data plane.
- **A put replaces the object.** `version` is always 1. The content of the
  replaced object is not removed from the backend.
- **Only the objects group is served.** There are no bucket or multipart-upload
  calls. Replication, migration, archive, restore, verification, object policy,
  backend, tenant usage and quota, batch and streaming calls are not served.
