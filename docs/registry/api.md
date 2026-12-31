# Trusted Registry — API

> **Status: NORMATIVE** · Scope: registry routes on every transport · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> One row per capability, showing its form on each of the six transports. A
> transport that does not carry a capability is written `MISSING`, never
> omitted — omitting it hides the gap.

---

## 1. The six transports

The SDK declares exactly six protocols (`sdk/go/protocol.go`):

| Transport | Constant | How it reaches the daemon |
|---|---|---|
| Embedded | `ProtocolEmbedded` | In-process; gRPC method strings dispatched straight to service implementations (`sdk/go/transport/embedded/`) |
| Unix | `ProtocolUnix` | **gRPC over a Unix domain socket** (`sdk/go/transport/unix/adapter.go`) |
| gRPC | `ProtocolGRPC` | gRPC over TCP |
| REST | `ProtocolREST` | HTTP/HTTPS under `/api/v1` |
| QUIC | `ProtocolQUIC` | Binary opcode protocol over QUIC, MessagePack payloads |
| MCP | `ProtocolMCP` | JSON-RPC tools for AI/LLM clients |

**Unix is not a separate surface.** It is the same gRPC service set over a
socket instead of a TCP port, so any RPC in the gRPC column is available on Unix
with the same name and message types. Rows below therefore give gRPC and Unix
one column.

`ServiceRegistry.Registry` (`sdk/go/transport/embedded/adapter.go`) holds a
`platformv1.RegistryServiceServer`, so the embedded transport carries the whole
gRPC service.

---

## 2. Capability matrix

`RegistryService` is defined in `pkg/api/grpc/proto/registry.proto`; MCP tools in
`pkg/api/mcp/registry_tools.go`. Two REST servers serve the same six routes with
the same handlers (`pkg/webservice/v1/rest/registry/handlers.go`): the web
service (`Router.RegisterRoutes` in `router.go` of that package) and the daemon
REST server (`SetRegistryHandlers` in `pkg/api/daemon/rest_service.go`).

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| List images | `GET /api/v1/compute/images` | `RegistryService.List` | `MISSING — docs/13 G7` | `platform_registry_list` | `ServiceRegistry.Registry` |
| Inspect image | `GET /api/v1/compute/images/{repository}` (any other `Accept`) | `RegistryService.Inspect` | `MISSING — docs/13 G7` | `platform_registry_inspect` | `ServiceRegistry.Registry` |
| Pull image | `GET /api/v1/compute/images/{repository}` (`Accept: application/x-trusted-platform-image`) | `RegistryService.Pull` (server stream) | `MISSING — docs/13 G7` | **deliberately absent** (§4) | `ServiceRegistry.Registry` |
| Push image | `POST /api/v1/compute/images` | `RegistryService.Push` (client stream) | `MISSING — docs/13 G7` | **deliberately absent** (§4) | `ServiceRegistry.Registry` |
| Delete image | `DELETE /api/v1/compute/images/{repository}` | `RegistryService.Delete` | `MISSING — docs/13 G7` | `platform_registry_delete` | `ServiceRegistry.Registry` |
| Registry status | `GET /api/v1/compute/images/status` | `RegistryService.Status` | `MISSING — docs/13 G7` | `platform_registry_status` | `ServiceRegistry.Registry` |

`{repository}` is matched as `{repository:.+}` because OCI references contain
slashes (`registry.example.com/library/alpine:3.20`). The matched segment
includes any trailing `:tag`; the handler splits it.

The list and push routes answer with and without a trailing slash.

**List.** `repository`, `limit` (default 200) and `offset` are query parameters.
The answer carries `images` and `total`.

**Push.** The body is the image document: a JSON object with `manifest`,
`config` and `layers`, as the gRPC `Pull` stream and `platformctl registry pull`
write it. The options are headers; the ones that switch something on take the
value `true`:

| Header | Meaning |
|---|---|
| `X-Trusted-Platform-Repository` | Repository; the query parameter `repository` is the other form. Required |
| `X-Trusted-Platform-Tag` | Tag; with the `repository` query parameter, `tag` is a query parameter too. Default `latest` |
| `X-Trusted-Platform-Sign` | Sign the manifest |
| `X-Trusted-Platform-Signing-Key-ID` | KMS key to sign with. Default `registry-default` |
| `X-Trusted-Platform-Encrypt` | Ask the registry to encrypt the layers; the daemon refuses it |
| `X-Trusted-Platform-Encrypt-Key-ID` | Key for that encryption |
| `X-Trusted-Platform-Overwrite` | Replace an existing tag |

A body over 4 GiB answers `413`.

**Pull.** The answer is that same image document, with the content type
`application/x-trusted-platform-image`.

**The SDK REST client.** `List`, `Status`, `Inspect` and `Delete` over the SDK
REST transport use these routes (`sdk/go/transport/rest/registry_reads.go`,
`registry_delete.go`). `Inspect` and `Delete` need both `repository` and
`reference` and send `{repository}:{reference}` in the path; an empty one is
refused with `InvalidArgument` before a request is sent, so an `Inspect` by
digest alone is not carried over REST. `List` carries `repository`, `limit` and
`offset` only; a type, label selector, cursor or sort order is refused with
`InvalidArgument` in the same way. `Inspect` decodes the artifact and its
tags only. The transport carries no `Push` and no `Pull`.

**QUIC carries no registry opcode**: `sdk/go/wire/quicwire` defines none.

---

## 3. OCI Distribution v2 API

The registry also serves the standard OCI distribution API so unmodified
container tooling works against it. These routes are **REST only** — that is the
specification, not a gap. Registered in
`pkg/webservice/v1/rest/registry/ocidist.go`:

| Method | Path | Purpose |
|---|---|---|
| GET | `/v2` and `/v2/` | Version check |
| GET | `/v2/_catalog` | Repository catalog |
| GET | `/v2/{name}/tags/list` | Tag list for a repository |
| HEAD | `/v2/{name}/manifests/{reference}` | Manifest existence and digest |
| GET | `/v2/{name}/manifests/{reference}` | Fetch manifest |
| PUT | `/v2/{name}/manifests/{reference}` | Publish manifest |
| DELETE | `/v2/{name}/manifests/{reference}` | Delete manifest |
| POST | `/v2/{name}/blobs/uploads/` | Begin a blob upload; with `?digest=` the body is the whole blob and is stored at once |
| PATCH | `/v2/{name}/blobs/uploads/{uuid}` | Append to an upload |
| PUT | `/v2/{name}/blobs/uploads/{uuid}` | Complete an upload |
| DELETE | `/v2/{name}/blobs/uploads/{uuid}` | Cancel an upload |
| HEAD | `/v2/{name}/blobs/{digest}` | Blob existence |
| GET | `/v2/{name}/blobs/{digest}` | Fetch blob |

`{name}` is `{name:.+}` for the same slash reason. The distribution spec's
upload-cancel route (`DELETE /v2/{name}/blobs/uploads/{uuid}`) is also served,
so a client can release a session it abandons.

### Who may call `/v2`

Every `/v2` route is mounted behind a gate. Two principals are admitted, the
same two the attestation quote routes take (`Router.RegisterRootRoutes`, `pkg/webservice/v1/router.go`):

- **A machine caller** presenting an mTLS identity chained to the platform
  anchors and admitted by the node's caller-admission policy
  (`pkg/attestation/calleradmission`). A refused machine caller is refused — it
  is not offered the operator path as a second chance. With no policy
  configured, no machine caller is admitted.
- **An operator** through the admin chain (`admin` role) when no client
  certificate is presented.

Reads (version check, catalog, tags, manifest and blob `GET`/`HEAD`) and writes
(manifest `PUT`/`DELETE`, uploads and cancels) are gated separately
(`OCIDistGates`). Both take the same principals.

A machine caller whose issuer is not trusted, or whose certificate carries no
identity, gets `401`; any other refusal gets `403`. When the daemon has no
registry, no `/v2` route is mounted.

`PUT` takes OCI manifests and indexes and Docker v2 manifests and manifest
lists. Another media type answers `400` with `MANIFEST_INVALID`.

### Upload bounds

Uploads are buffered in memory until committed, so they are capped
(`OCIDistLimits`, defaults in `DefaultOCIDistLimits`): manifest body 4 MiB, one
chunk 256 MiB, one blob 4 GiB, 8 GiB in flight across all sessions, and a
15-minute idle window after which a session is evicted and its bytes released.
A body over its cap answers `413`; a table at its in-flight cap answers `429`
with the spec's `TOOMANYREQUESTS` code. A digest mismatch on commit answers `400`
with `DIGEST_INVALID` and releases the session, so the client starts the upload
again. An unknown session answers `404` with `BLOB_UPLOAD_UNKNOWN`.

---

## 4. Deliberate omissions

`Push` and `Pull` are **not** exposed as MCP tools, and that is a decision, not
an oversight (`pkg/api/mcp/registry_tools.go`): binary blob transfer over
JSON-RPC is a poor fit, and both are served by gRPC and REST. An LLM
client that needs image bytes calls those transports. Do not "complete" the MCP
surface by adding them. The SDK MCP transport follows suit: it maps the four
unary methods onto the four tools and no tool for `Push` or `Pull`
(`sdk/go/transport/mcp/registry.go`).

---

## 5. Authorization

| Operation | Scope | gRPC, Unix | MCP | REST |
|---|---|---|---|---|
| List | `registry:read` | scope | scope | scope on the daemon server; `admin` role on both |
| Inspect | `registry:read` | scope | scope | as List |
| Status | `registry:read` | scope | scope | as List |
| Pull | `registry:read` | scope | not served | as List |
| Push | `registry:write` | scope | not served | as List |
| Delete | `registry:delete` | scope | scope | as List |

The gRPC scopes are in `pkg/api/grpc/method_permissions.go` and the MCP ones in
`pkg/api/mcp/tool_permissions.go`. Both catalogs deny an operation they do not
list ([`docs/auth/architecture.md`](../auth/architecture.md)). A caller without
the scope gets `PermissionDenied` (`-32003` on MCP) and the operation does not
run.

The web service requires the `admin` role on every `/api/v1/compute/images`
route. The daemon REST server requires the scope and the `admin` role. The
operator certificate the platform issues at initialization is an admin there and
needs no token.

`/v2` takes the caller gate of §3 and no registry scope: `/compute/images` is
the management view of the registry, `/v2` is the machine protocol.

This registry holds one set of artifacts for the whole deployment, which is the
system tenant's: no transport scopes them to another tenant. go-quicbaas
`oci-registry` takes its place (row `registry` in [SPEC.md](../SPEC.md)). There
a repository belongs to one tenant; list, pull, push and delete answer that
tenant only, unless its tenant publishes the repository for reading. Publishing
is the tenant administrator's own act and is recorded in the tenant's audit
trail; it gives others a pull and nothing else. An image meant for every tenant
is the system tenant's, published the same way. A system administrator lists,
inspects and deletes the images of the system tenant only (the project owner's
decisions, company rulings 1347, 2332 and 2386).

---

## 6. Status and error mapping

| Cause | gRPC, Unix and embedded | MCP | REST `/compute/images` |
|---|---|---|---|
| Unknown image | `NotFound` | `NotFound` | 404 |
| Missing repository or reference | `InvalidArgument` | `InvalidArgument` | 400 |
| Reference outside the OCI name grammar, for example an uppercase repository (`grpcapi.ErrInvalidArtifactReference`) | `InvalidArgument` | `InvalidArgument` | 400 |
| Tag exists and overwrite is not set (`grpcapi.ErrArtifactAlreadyExists`) | `AlreadyExists` | not served | 400 |
| Signing or encryption asked for but not configured (`grpcapi.ErrRegistryNotConfigured`) | `FailedPrecondition` | not served | 500 |
| Body over the push limit | not produced | not served | 413 |
| No registry in the daemon | `FailedPrecondition` | `Unavailable` | 503 from the web service; the daemon REST server mounts no route and answers 404 |
| No credential | `Unauthenticated` | refused | 401 |
| Scope or role missing | `PermissionDenied` | `PermissionDenied` | 403 |
| Any other failure | `Internal` | `Internal` | 500 |

The gRPC column is `RegistryErrorStatus` (`pkg/api/grpc/registry_service.go`);
MCP takes the same codes through `ErrRegistryServiceFailed`
(`pkg/api/daemon/mcp_registry.go`). The REST column is `writeServiceError` in
`pkg/webservice/v1/rest/registry/handlers.go`. On list and status that handler
answers every failure with 500.

A push that asks for signing or encryption the daemon does not have stores
nothing, and the error message names what is missing.

**A `/v2` path no route claims answers a JSON 404, not the web console**
(`apiPathPrefixes` in `pkg/webservice/webserver_v1.go`; see
[`docs/bootstrap/api.md`](../bootstrap/api.md) §2). The body is the platform's
`{error, path, message}` envelope rather than the OCI `errors` array.

---

## 7. Listing and paging

The registry applies three inputs of a list request: `repository`, `limit` and
`offset`. The request message and the MCP tool also carry `artifact_type`,
`cursor`, `sort_by`, `ascending` and a label selector (`match_labels`,
`match_expressions` on MCP); the registry does not apply them. The answer's total
is the number of images returned, `has_more` is false and there is no next
cursor. To page, raise `offset` by `limit` until fewer images than `limit` come
back. A `limit` of `0` over gRPC returns every image; the REST route takes 200 when
the parameter is left out.

The OCI `_catalog` and `tags/list` routes return the whole list: `n` and `last`
are not applied.

---

## 8. Versioning

Platform routes are under `/api/v1` and the gRPC package is `platform.v1`. The
OCI routes are under `/v2`, which is the **distribution specification's**
version, unrelated to the platform's.

---

## 9. SDK client

`sdk/go/services/registry` has `Status`, `List`, `Inspect` and `Delete`, the
same four with SDK types (`StatusDomain`, `ListDomain`, `InspectDomain`,
`DeleteDomain`), `Push` and `Pull`, which return the gRPC streams, and
`GRPCClient()` for the generated client.
