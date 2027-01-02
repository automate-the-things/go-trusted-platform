# Web Server — API

> **Status: NORMATIVE** · Scope: routes owned by `pkg/webservice` itself, on every transport · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> One row per capability across all six transports. A transport that does not
> carry a capability is written explicitly, never omitted.

---

## 1. Scope of this file

**This documents what the web server *is*, not what it *serves*.**

`WebServerV1` mounts the whole `/api/v1` REST surface — 31 route groups
belonging to CA, KMS, IAM, device, attestation, compute, SDN, DNS, tenant,
registry and the rest. Those routes belong to **their own** feature folders,
and this file does not repeat them. It covers the handful of capabilities the
web server owns itself: asset delivery, the wiring snapshot, the capabilities
listing, the system routes, and the browser sign-in path.

For the transport model, the QUIC frame and opcode vocabulary, and the
platform-wide authorization picture, see
[`docs/daemon/api.md`](../daemon/api.md). This server **is** that document's
REST transport.

## 2. The six transports, and why five of them are empty here

`sdk/go/protocol.go` declares six: `ProtocolEmbedded`, `ProtocolUnix`,
`ProtocolGRPC`, `ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`.

**Every capability in this feature is HTTP-shaped and REST-only.** There is no
`WebService` in `ServiceRegistry` (`sdk/go/transport/embedded/adapter.go`
lists 35 services and none of them is for the web server), no `.proto` for it, no QUIC opcode range, and no
`web_*` MCP tool.

Two different markers appear in the tables below, and the difference is
deliberate:

- **`n/a — HTTP-only by design`** — serving an HTML file over gRPC is not a
  capability; the absence is intended.
- **`MISSING — docs/13 G7`** — a capability that a non-browser client could
  reasonably need and cannot reach.

## 3. Asset delivery

Served by the handler for paths no route claims (`serveUnclaimedPath`) and by
the virtual hosts. The documentation answers `GET` and `HEAD`; for the others
there is no method restriction beyond what `http.ServeFileFS` and
`http.ServeContent` impose.

The console rows hold for a `platformd` built with the `webui` tag. A build
without it answers those paths like any path nobody defined: 404.

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Serve the console shell (`webui`) | `GET /` → `index.html` | n/a — HTTP-only by design | n/a | n/a | n/a |
| Serve a console asset (`webui`) | `GET /<path>` | n/a — HTTP-only by design | n/a | n/a | n/a |
| Serve a console directory (`webui`) | `GET /<dir>/` → `<dir>/index.html` | n/a — HTTP-only by design | n/a | n/a | n/a |
| SPA fallback (`webui`) | any unmatched non-excluded path → `index.html` | n/a — HTTP-only by design | n/a | n/a | n/a |
| Next dynamic-route fallback (`webui`) | unmatched path → nearest `…/__placeholder__/index.html` | n/a — HTTP-only by design | n/a | n/a | n/a |
| API documentation | `GET`, `HEAD /swagger/<path>` → `<home>/swagger/<path>` | n/a — HTTP-only by design | n/a | n/a | n/a |
| Path rewrite | first matching `rewrite[]` rule rewrites the path | n/a — HTTP-only by design | n/a | n/a | n/a |
| Virtual-host static serving | `GET /<path>` with a matching `Host` → the host's own directory | n/a — HTTP-only by design | n/a | n/a | n/a |
| Virtual-host reverse proxy | any method, matching `Host` with `proxy.backends` | n/a — HTTP-only by design | n/a | n/a | n/a |

**Ordering matters and is not configurable.** On the listener's own hosts:
rewrite → documentation → console. In the console and on a virtual host: exact
file → directory index → non-SPA exclusion → `__placeholder__` walk → SPA
index → 404. A virtual host has the same fallbacks over its own directory and
its own `index`; a path that leaves that directory, by `..` in a rewrite target
or by a link, is a 404 with no fallback.

**The non-SPA exclusion list is `/api/`, `/v1/`, `/v2/`, `/.well-known/`,
`/_next/`, `/static/`.** A miss under the first four (`apiPathPrefixes`)
returns a JSON 404; a miss under `/_next/` or `/static/` returns plain-text 404.
In the console and on a virtual host everything
else falls back to the SPA shell with **status 200** — a client that treats
"200 with HTML" as success will not notice a bad URL. A miss under `/swagger/`
is a 404 on the listener's own hosts.

**The virtual-host reverse proxy is unauthenticated.** No auth chain, no zone
check, no attestation, no identity headers. The authenticating proxy is a
different feature ([`docs/proxy/`](../proxy/)).

`addAltSvcHeader` sets `Alt-Svc: h3=":<tls-port>"; ma=86400` on every response of
the HTTPS and HTTP/3 listeners, not on the plain-HTTP redirect. It names the configured
`tls-port`, where HTTP/3 listens on UDP; with `tls-port: 0` the header is not
sent.

## 4. Introspection

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded | Auth |
|---|---|---|---|---|---|---|
| Service wiring snapshot | `GET /api/v1/platform/service-registry` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | **none** |
| Route capabilities | `GET /api/v1/capabilities` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | any authenticated caller |
| Liveness status | `/api/v1/status` | [`GetStatus`](../daemon/api.md) | [`GetStatus`](../daemon/api.md) | [`GetStatus`](../daemon/api.md) | [`GetStatus`](../daemon/api.md) | none |
| Server public key (PEM) | `/api/v1/pubkey` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | none |
| Server certificate (PEM) | `/api/v1/certificate` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | none |
| Server configuration | `/api/v1/config` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | platform token or JWT, then JWT |
| System event log page | `/api/v1/events/{page}` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | platform token or JWT, then JWT |

The five system routes (`pkg/webservice/v1/router/system.go`) have no method
restriction. `/api/v1/status` returns `status`, `uptime` and `timestamp` and no
configuration. Two handlers return no data yet: `/api/v1/config` answers `200`
with an empty body, and `/api/v1/events/{page}` returns the page number it was
given.

**`/api/v1/capabilities`** lists every service and every mounted route:
`{"capabilities": [...], "total": N, "enabled": M}`. An entry has `op`, `kind`,
`service`, `enabled` and, when it is disabled, `reason`: `not-configured: <name>`
for a service that is not wired or a route whose backend this node lacks (for
example `not-configured: gateway` and `not-configured: gateway-bgp`,
[gateway API](../gateway/api.md) §11), `unimplemented` for a route whose backend does
not serve the operation, or `blocked: integration`. The tenant barrier and tenant
key routes are listed as `not-configured: tenant-barrier` and
`not-configured: tenant-key` on a server whose tenant manager does not have them.
The backend checks of one request have a deadline of 5 seconds. With the
`debug` flag, `debugRoutes()` also logs the route table. The Go SDK reads the list
with `client.Capabilities(ctx)`
([user guide](../sdk/user.md#what-the-server-offers)).

**`/api/v1/platform/service-registry`** returns
`{"services": [...], "total": N, "configured": M}` — one entry per service the
daemon knows about, with `name`, `prefix`, `configured`, `reason` and
`updated_at`. It is deliberately unauthenticated: a client must be able to show
unconfigured services without a token, and the endpoint reports **wire state only, never
configuration values**. It is mounted after every route group, so it
observes all of them; and it is exempt from the "unconfigured service gets a
503 stub" rule, because the stub would otherwise mask the endpoint that
reports the stubs.

Every unconfigured service answers the same body shape — `{code, error, success,
service, reason}` — where `reason` is the stable discriminator
`SERVICE_NOT_CONFIGURED` (`ReasonServiceNotConfigured` in
`pkg/webservice/v1/response/service_availability.go`). A client decides
"this node does not host the service" from **status 503 plus that
discriminator**; the `error` text is operator-facing text and is not a
contract. The TypeScript SDK lifts `reason`/`service` into `ApiError.details`
and ships the predicate as `isServiceNotConfigured(err)`.

**Two producers, one contract.** A service the daemon never wired is caught by
the registry's catch-all stub above. A service whose *router* is registered but
whose *backend* is absent on this node — PXE and the local gateway service on a
control plane, where both run on the gateway role — never reaches that stub, so
its gRPC handler answers `codes.Unavailable` carrying a `google.rpc.ErrorInfo`
detail (`reason` `SERVICE_NOT_CONFIGURED`, domain `go-trusted-platform`,
metadata `service`). `protorest.WriteError` lifts that detail into the identical
REST body, so a client has one rule regardless of which producer answered — and
because the detail rides the gRPC status rather than a Go type, gRPC, QUIC and
MCP callers read the same discriminator.

The discriminator is deliberately **absent** from a 503 raised by a service this
node *does* host — "gateway is not running", a transient backend outage. Those
are operator-actionable failures on a node with the role, and a client must
show them as errors.

An operator on gRPC cannot ask "which services are wired?", so these rows are
`MISSING` and not `n/a`.

## 5. Browser sign-in

REST base `/api/v1`. The console calls these routes; the
credential model and the user store are IAM's ([`docs/iam/`](../iam/)).

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded | Auth |
|---|---|---|---|---|---|---|
| Issue a session (mTLS factor) | `/api/v1/login` — **answers 403** | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | none |
| Refresh a JWT | `/api/v1/login/refresh` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | JWT |
| Begin WebAuthn registration | `/api/v1/webauthn/registration/begin` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | none |
| Finish WebAuthn registration | `/api/v1/webauthn/registration/finish` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | none |
| Begin WebAuthn login | `/api/v1/webauthn/login/begin` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | none |
| Finish WebAuthn login | `/api/v1/webauthn/login/finish` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | none |
| WebAuthn registration status | `GET /api/v1/webauthn/registration/status` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | none |

**`/api/v1/login` is closed.** The platform cannot bind the client certificate of
the caller to the login ceremony, so the mTLS factor is declined
([`docs/auth/api.md`](../auth/api.md) §3). WebAuthn is the working browser login.
The WebAuthn routes exist only when the `webauthn` section is configured.

**Only `registration/status` restricts its method.** The other four WebAuthn
routes are registered with a bare `HandleFunc` and therefore answer **any**
HTTP method; the handler is what enforces the ceremony's shape. Likewise
`/login` and `/login/refresh` carry no `.Methods(...)` restriction — the
Swagger annotations say `[post]` and `[get]` but the router does not enforce
it.

**`FIDO2Service` on gRPC is not this.** It covers local FIDO2 device
enumeration and ceremony-role binding, not the browser relying-party flow. A
headless client wanting to complete a WebAuthn ceremony against the platform
has only REST.

**The registration and login routes are unauthenticated by necessity** — they
are how a caller becomes authenticated.

## 6. What the token buys

A completed WebAuthn login returns a locally minted JWT, valid for
`webservices[].jwt.expiration` **minutes** (default 60).
`/api/v1/login/refresh` exchanges a valid one for a new one.

When `jwt.platform-token.enabled` is true, protected routes are validated
against the **broker's** tokens instead — JWKS by `kid`, `iss`/`aud`/`exp`,
optional DPoP binding to `cnf.jkt`, `scp` → RBAC, `tenant_id` → row-level
security. Precedence for protected system routes is platform token, then the locally
minted JWT. This is offline `scp` enforcement, not a local
authorization decision ([architecture.md](architecture.md) §6.2).

Per-route `scp` requirements are not this feature's to state: they belong to
each service's folder and to the platform-wide catalogs in
[`docs/daemon/api.md`](../daemon/api.md) §5.

## 6a. Surfaces

A webservice's route table depends on its `surface`. `full` (default)
mounts everything in §7 plus the console. `edge` mounts only the virtual
hosts, `/api/v1/acme/**` when the node has an ACME server, and the
plaintext→TLS redirect; every other path is `404` on a served host and `421`
on an unknown host. `TestEdgeSurface_RouteSetIsAWhitelist` pins the edge
route set, so a route added to the platform later cannot appear on a public
listener without failing the build.

`provisioning` mounts only `GET /api/v1/platform/devices/config`, the
unauthenticated boot-time config fetch, and the plaintext→TLS redirect. Every
other path is the JSON `404` an unknown route gets. No other surface mounts the
route, so a `full` or `edge` listener answers it with that same `404`.
`TestProvisioningSurface_RouteSetIsTheConfigRouteAlone` pins the route set and
`TestFullSurface_ConfigRouteIsAnUnknownRoute` pins the refusal on a general
listener. The route's contract is in
[`docs/device/api.md`](../device/api.md) §5.

## 7. Mounted, not owned

| Surface | Where | Documented in |
|---|---|---|
| `/api/v1/...` — every platform service | `pkg/webservice/v1/router.go` and `rest/<service>/` | that service's feature folder |
| `/v2/...` — OCI distribution | mounted on the **root** router by `Router.RegisterRootRoutes`, only when `OCIDistBackend()` is non-nil, behind the caller gate and admin chain | [`docs/registry/`](../registry/) |
| `/health`, `/health/live`, `/health/ready` | mounted on the **root** router by `Router.RegisterRootRoutes` (`pkg/api/healthprobe`), on the `full` surface | [`docs/health/`](../health/) |
| `/swagger/...` | the API documentation from `<home>/swagger`, in both builds; `make swagger` and `make swagger-ui` write it. 404 when it is not there | [engineering.md](engineering.md) §8.3 |

`/v2` is at the host root because the distribution specification requires it —
under `/api/v1` a `docker pull` against the platform registry fails.

## 8. Status and error mapping

Errors this server produces itself (as opposed to the services it hosts):

| Condition | Status | Body |
|---|---|---|
| Miss under `/api/`, `/v1/`, `/v2/` or `/.well-known/` | 404 | `{"error":"not found","path":"…","message":"the requested API endpoint does not exist"}` |
| Miss under `/_next/` or `/static/` | 404 | plain text |
| Miss elsewhere, on a build without `webui` or a virtual host with no index file | 404 | plain text |
| Miss under `/swagger/` | 404 | plain text |
| SPA fallback served | **200** | the shell |
| Embedded file stat failure | 500 | `Internal Server Error` |
| Virtual-host proxy: no backends configured | 500 | `No backend servers configured` |
| Virtual-host proxy: backend URL unparseable | 500 | `Invalid backend URL` |
| Virtual-host proxy: backend unreachable | 502 | `Proxy error` |
| Source over its request rate | 429 | `too many requests`, with `Retry-After` |
| Unknown `Host` on the redirect or an `edge` listener | 421 | `misdirected request: unknown host` |
| Service registry with no response writer | 500 | `registry: response writer not configured` |
| An unconfigured service's routes | 503 | the registry stub, with a reason |

`/api/v1` responses use the `WebServiceResponse` envelope
(`sdk/go/wire/restwire`), written by `pkg/webservice/v1/response`
(`Success200` and friends); that contract belongs to the services.

## 9. Pagination

**None.** The service registry returns every service and the capabilities listing
returns every route.

---

## Console coverage of the backend operations

The web console (`web/`) and the desktop frontend (`cmd/platformctl/frontend/`)
live in the trusted-platform-console repository. The page, view and spec columns
name files there; none of them is in this repository.

One row per gRPC operation (`Service.Rpc`) declared in
`pkg/api/grpc/proto/*.proto`: 534 operations in 36 services.
[Console calls checked against the server](#console-calls-checked-against-the-server) goes the other way: it checks every call the
console makes against the routes the server registers.

### How to read this file

- **REST**: the route that serves the operation, as registered in
  `pkg/webservice/v1/testdata/routes.golden`. `-` means the operation has no REST
  route.
- **Web page**: the page under `web/src/app` (route groups kept) that calls the
  operation through the TypeScript SDK (`sdk/javascript/src/services`), directly
  or through a feature component it imports. A page marked `(read-only)` shows
  the resource but does not perform this write.
- **platformctl**: the view in `cmd/platformctl/frontend/src` that performs the
  operation through the desktop daemon binding.
- **Playwright spec**: the file under `web/e2e` that navigates to the page.
- **Status**:
  - `covered`: a page performs the operation and a spec visits that page;
  - `partial`: a page or platformctl view performs it but no spec visits the
    page, or the only page for the resource is read-only for this write;
  - `missing`: no page and no platformctl view performs it;
  - `not-UI: <reason>`: daemon-internal, host-local, streaming plumbing or
    agent-to-agent operation;
  - `gated-off: <reason>`: the caller and its real-server spec exist, but the
    spec skips because the server cannot set up its precondition; counted as
    `partial` in the summary;
  - `blocked: integration`: depends on the go-quicbaas data plane (cache,
    messaging, object storage, scheduler), or on a go-quicbaas SDK verb the
    pinned embedded transport lacks;
  - `unmapped`: the operation is served here and its console side is not
    recorded.

### AttestationService (`attestation.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `AttestationService.GetManifest` | `GET /api/v1/attestation/manifests/{id}` | `(dashboard)/attestation/[id]/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `AttestationService.BuildManifest` | `POST /api/v1/attestation/manifests/build` | `(dashboard)/attestation/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `AttestationService.VerifyManifest` | `POST /api/v1/attestation/manifests/verify` | `(dashboard)/attestation/[id]/page.tsx`<br>`(dashboard)/attestation/verify/page.tsx` | - | `real-server/attestation-verify.spec.ts` | covered |
| `AttestationService.ListManifests` | `GET /api/v1/attestation/manifests` | `(dashboard)/attestation/eventlogs/page.tsx`<br>`(dashboard)/attestation/manifests/page.tsx`<br>`(dashboard)/attestation/page.tsx` (+2) | - | `tpm-attestation.spec.ts`<br>`real-server/attestation-manifest-reads.spec.ts` | covered |
| `AttestationService.DeleteManifest` | `DELETE /api/v1/attestation/manifests/{id}` | `(dashboard)/attestation/manifests/page.tsx`<br>`(dashboard)/attestation/[id]/page.tsx` | - | `real-server/attestation-manifests.spec.ts` | covered |
| `AttestationService.GetAttestationQuote` | `POST /api/v1/attestation/quote` | `(dashboard)/attestation/quotes/page.tsx` | - | `real-server/attestation-quotes.spec.ts` | covered |
| `AttestationService.VerifyAttestationQuote` | `POST /api/v1/attestation/quote/verify` | `(dashboard)/attestation/quotes/page.tsx` | - | `real-server/attestation-quotes.spec.ts` | covered |
| `AttestationService.CollectHostAttestation` | `POST /api/v1/attestation/host` | `(dashboard)/attestation/collect/page.tsx` | - | `real-server/attestation-collect.spec.ts` | covered |
| `AttestationService.CollectVMAttestation` | `POST /api/v1/attestation/vm/{id}` | `(dashboard)/attestation/collect/page.tsx` | - | `real-server/attestation-collect.spec.ts` | covered |
| `AttestationService.CollectContainerAttestation` | `POST /api/v1/attestation/container/{id}` | `(dashboard)/attestation/collect/page.tsx` | - | `real-server/attestation-collect.spec.ts` | covered |
| `AttestationService.GetDeviceReport` | `GET /api/v1/attestation/reports/{device_id}` | `(dashboard)/devices/[id]/page.tsx` | - | `real-server/attest-cert-record.spec.ts`<br>`real-server/attestation-reports.spec.ts`<br>`real-server/devices-port.spec.ts` | covered |
| `AttestationService.ListDeviceReports` | `GET /api/v1/attestation/reports` | `(dashboard)/attestation/page.tsx`<br>`(dashboard)/devices/page.tsx` | - | `real-server/attestation-reports.spec.ts`<br>`real-server/dashboard.spec.ts`<br>`real-server/devices-port.spec.ts` (+1) | covered |
| `AttestationService.RefreshDeviceReport` | `POST /api/v1/attestation/reports/{device_id}/refresh` | `(dashboard)/devices/[id]/page.tsx`<br>`(dashboard)/devices/page.tsx` | - | `real-server/attest-cert-record.spec.ts`<br>`real-server/attestation-reports.spec.ts`<br>`real-server/dashboard.spec.ts` (+1) | covered |
| `AttestationService.DescribeCallerPolicy` | `GET /api/v1/attestation/callers` | `(dashboard)/attestation/callers/page.tsx` | - | `real-server/attestation-callers.spec.ts` | covered |
| `AttestationService.StreamDeviceVerdicts` | - | - | - | - | not-UI: streaming plumbing |
| `AttestationService.PollDeviceVerdicts` | `GET /api/v1/attestation/verdicts` | `(dashboard)/attestation/verdicts/page.tsx` | - | `real-server/attestation-verdicts.spec.ts` | covered |

### BarrierService (`barrier.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `BarrierService.Init` | - | - | - | - | not-UI: root unseal on the local daemon socket |
| `BarrierService.GetStatus` | - | - | - | - | not-UI: root unseal on the local daemon socket |
| `BarrierService.Unseal` | - | - | - | - | not-UI: root unseal on the local daemon socket |
| `BarrierService.Seal` | - | - | - | - | not-UI: root unseal on the local daemon socket |
| `BarrierService.Rekey` | - | - | - | - | not-UI: root unseal on the local daemon socket |

### BMCService (`bmc.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `BMCService.PowerOn` | `POST /api/v1/bmc/{profileID:[0-9]+}/power` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.PowerOff` | `POST /api/v1/bmc/{profileID:[0-9]+}/power` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.PowerReset` | `POST /api/v1/bmc/{profileID:[0-9]+}/power` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.PowerCycle` | `POST /api/v1/bmc/{profileID:[0-9]+}/power` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.PowerStatus` | `GET /api/v1/bmc/{profileID:[0-9]+}/power` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.SetBootDevice` | `POST /api/v1/bmc/{profileID:[0-9]+}/boot-device` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.GetBootDevice` | `GET /api/v1/bmc/{profileID:[0-9]+}/boot-device` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.MountISO` | `POST /api/v1/bmc/{profileID:[0-9]+}/virtual-media` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.UnmountISO` | `DELETE /api/v1/bmc/{profileID:[0-9]+}/virtual-media` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.VirtualMediaStatus` | `GET /api/v1/bmc/{profileID:[0-9]+}/virtual-media` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.GetSensors` | `GET /api/v1/bmc/{profileID:[0-9]+}/sensors` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.GetSystemInfo` | `GET /api/v1/bmc/{profileID:[0-9]+}/system-info` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.Provision` | `POST /api/v1/bmc/{profileID:[0-9]+}/provision` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.ProvisionStatus` | `GET /api/v1/bmc/{profileID:[0-9]+}/provision` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.GetWebCertificate` | `GET /api/v1/bmc/{profileID:[0-9]+}/cert` | `(dashboard)/devices/bmc/page.tsx` | `BMC.svelte` | `real-server/bmc.spec.ts` | covered |
| `BMCService.ReplaceWebCertificate` | `PUT /api/v1/bmc/{profileID:[0-9]+}/cert` | `(dashboard)/devices/bmc/page.tsx` | - | `real-server/bmc.spec.ts` | covered |
| `BMCService.EnrollBMC` | `POST /api/v1/bmc/{profileID:[0-9]+}/enroll` | `(dashboard)/devices/bmc/page.tsx` | - | `real-server/bmc.spec.ts` | covered |
| `BMCService.RestoreFactoryCert` | `POST /api/v1/bmc/{profileID:[0-9]+}/cert/restore` | `(dashboard)/devices/bmc/page.tsx` | - | `real-server/bmc.spec.ts` | covered |
| `BMCService.ListUsers` | `GET /api/v1/bmc/{profileID:[0-9]+}/users` | `(dashboard)/devices/bmc/page.tsx` | - | `real-server/bmc.spec.ts` | covered |
| `BMCService.CreateUser` | `POST /api/v1/bmc/{profileID:[0-9]+}/users` | `(dashboard)/devices/bmc/page.tsx` | - | `real-server/bmc.spec.ts` | covered |
| `BMCService.DeleteUser` | `DELETE /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}` | `(dashboard)/devices/bmc/page.tsx` | - | `real-server/bmc.spec.ts` | covered |
| `BMCService.SetUserPassword` | `PUT /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}/password` | `(dashboard)/devices/bmc/page.tsx` | - | `real-server/bmc.spec.ts` | covered |
| `BMCService.SetUserPrivilege` | `PUT /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}/privilege` | `(dashboard)/devices/bmc/page.tsx` | - | `real-server/bmc.spec.ts` | covered |
| `BMCService.EnableUser` | `POST /api/v1/bmc/{profileID:[0-9]+}/users/{slot}/enable` | `(dashboard)/devices/bmc/page.tsx` | - | `real-server/bmc.spec.ts` | covered |
| `BMCService.DisableUser` | `POST /api/v1/bmc/{profileID:[0-9]+}/users/{slot}/disable` | `(dashboard)/devices/bmc/page.tsx` | - | `real-server/bmc.spec.ts` | covered |
| `BMCService.DiscoverMACs` | `GET /api/v1/bmc/{profileID:[0-9]+}/macs` | - | - | - | missing |

### CAService (`ca.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `CAService.GetCAInfo` | `GET /api/v1/ca/info` | - | - | - | missing |
| `CAService.InitCA` | `POST /api/v1/ca/init` | - | - | - | missing |
| `CAService.InstallCACertificates` | `POST /api/v1/ca/trust/install` | - | - | - | missing |
| `CAService.UninstallCACertificates` | `POST /api/v1/ca/trust/uninstall` | - | - | - | missing |
| `CAService.IssueCertificate` | `POST /api/v1/ca/certificates` | `(dashboard)/ca/certificates/page.tsx` | - | `real-server/ca-port.spec.ts`<br>`real-server/dashboard.spec.ts` | covered |
| `CAService.SignCSR` | `POST /api/v1/ca/sign-csr` | - | - | - | missing |
| `CAService.GetCertificate` | `GET /api/v1/ca/certificates/{serial}` | `(dashboard)/ca/certificates/[id]/page.tsx` | - | `real-server/ca-port.spec.ts` | covered |
| `CAService.ListCertificates` | `GET /api/v1/ca/certificates` | `(dashboard)/ca/certificates/page.tsx`<br>`(dashboard)/dashboard/page.tsx` | - | `real-server/auth-port.spec.ts`<br>`real-server/ca-port.spec.ts`<br>`real-server/dashboard.spec.ts` (+1) | covered |
| `CAService.RevokeCertificate` | `DELETE /api/v1/ca/certificates/{serial}` | `(dashboard)/ca/certificates/[id]/page.tsx`<br>`(dashboard)/ca/certificates/page.tsx` | - | `real-server/ca-port.spec.ts`<br>`real-server/dashboard.spec.ts` | covered |
| `CAService.RenewCertificate` | `POST /api/v1/ca/certificates/{serial}/renew` | `(dashboard)/ca/certificates/page.tsx` | - | `real-server/ca-port.spec.ts`<br>`real-server/dashboard.spec.ts` | covered |
| `CAService.VerifyCertificate` | `POST /api/v1/ca/certificates/verify` | - | - | - | missing |
| `CAService.GetCRL` | `GET /api/v1/ca/crl` | `(dashboard)/ca/crl/page.tsx` | - | `real-server/ca-port.spec.ts` | covered |
| `CAService.GetCABundle` | `GET /api/v1/ca/bundle` | `(dashboard)/ca/bundle/page.tsx` | - | `real-server/ca-port.spec.ts` | covered |

### CacheService (`cache.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `CacheService.GetStats` | `GET /api/v1/cache/stats` | - | - | - | blocked: integration |
| `CacheService.Clear` | `DELETE /api/v1/cache/entries` | - | - | - | blocked: integration |
| `CacheService.GetConfig` | `GET /api/v1/cache/config` | - | - | - | blocked: integration |
| `CacheService.UpdateConfig` | `PATCH /api/v1/cache/config` | - | - | - | blocked: integration |

### CeremonyService (`ceremony.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `CeremonyService.Init` | - | - | - | - | missing |
| `CeremonyService.Status` | - | - | - | - | missing |
| `CeremonyService.ClaimCertBegin` | - | - | - | - | missing |
| `CeremonyService.ClaimCertComplete` | - | - | - | - | missing |
| `CeremonyService.ClaimShareBegin` | - | - | - | - | missing |
| `CeremonyService.ClaimShareComplete` | - | - | - | - | missing |
| `CeremonyService.SignCSR` | - | - | - | - | missing |

### ClusterService (`cluster.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `ClusterService.Bootstrap` | - | - | - | - | missing |
| `ClusterService.Join` | - | - | - | - | missing |
| `ClusterService.Leave` | - | - | - | - | missing |
| `ClusterService.GetStatus` | - | - | - | - | missing |
| `ClusterService.ListNodes` | - | - | - | - | missing |

### ComputeService (`compute.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `ComputeService.CreateVM` | `POST /api/v1/compute/vms` | `(dashboard)/compute/vms/page.tsx` | - | `real-server/compute-port.spec.ts` | covered |
| `ComputeService.StartVM` | `POST /api/v1/compute/vms/{id}/start` | `(dashboard)/compute/vms/[id]/page.tsx`<br>`(dashboard)/compute/vms/page.tsx` | - | `real-server/compute-port.spec.ts` | covered |
| `ComputeService.StopVM` | `POST /api/v1/compute/vms/{id}/stop` | `(dashboard)/compute/vms/[id]/page.tsx`<br>`(dashboard)/compute/vms/page.tsx` | - | `real-server/compute-port.spec.ts` | covered |
| `ComputeService.RebootVM` | `POST /api/v1/compute/vms/{id}/reboot` | `(dashboard)/compute/vms/[id]/page.tsx`<br>`(dashboard)/compute/vms/page.tsx` | - | `real-server/compute-port.spec.ts` | covered |
| `ComputeService.SuspendVM` | `POST /api/v1/compute/vms/{id}/suspend` | `(dashboard)/compute/vms/[id]/page.tsx` | - | `real-server/compute.spec.ts` | covered |
| `ComputeService.ResumeVM` | `POST /api/v1/compute/vms/{id}/resume` | `(dashboard)/compute/vms/[id]/page.tsx` | - | `real-server/compute.spec.ts` | covered |
| `ComputeService.DeleteVM` | `DELETE /api/v1/compute/vms/{id}` | `(dashboard)/compute/vms/[id]/page.tsx`<br>`(dashboard)/compute/vms/page.tsx` | - | `real-server/compute-port.spec.ts`<br>`real-server/compute.spec.ts` | covered |
| `ComputeService.GetVM` | `GET /api/v1/compute/vms/{id}` | `(dashboard)/compute/vms/[id]/page.tsx` | - | `real-server/compute.spec.ts` | covered |
| `ComputeService.ListVMs` | `GET /api/v1/compute/vms` | `(dashboard)/compute/snapshots/page.tsx`<br>`(dashboard)/compute/vms/page.tsx` | - | `real-server/compute-port.spec.ts`<br>`real-server/compute.spec.ts` | covered |
| `ComputeService.AttachVMConsole` | - | - | - | - | not-UI: streaming plumbing |
| `ComputeService.SendVMConsoleInput` | - | - | - | - | not-UI: streaming plumbing |
| `ComputeService.GetVMLogs` | - | - | - | - | not-UI: streaming plumbing |
| `ComputeService.ReadVMLogs` | `GET /api/v1/compute/vms/{id}/logs` | - | - | - | missing |
| `ComputeService.GetVMMetrics` | `GET /api/v1/compute/vms/{id}/metrics` | `(dashboard)/compute/vms/[id]/page.tsx` | - | `real-server/compute-vm-detail.spec.ts` | covered |
| `ComputeService.AttachDisk` | `POST /api/v1/compute/vms/{id}/disks` | `(dashboard)/compute/vms/[id]/page.tsx` | - | `real-server/compute-vm-detail.spec.ts` | covered |
| `ComputeService.DetachDisk` | `DELETE /api/v1/compute/vms/{id}/disks/{diskId}` | `(dashboard)/compute/vms/[id]/page.tsx` | - | `real-server/compute-vm-detail.spec.ts` | covered |
| `ComputeService.ResizeDisk` | `PATCH /api/v1/compute/vms/{id}/disks/{diskId}` | `(dashboard)/compute/vms/[id]/page.tsx` | - | `real-server/compute-vm-detail.spec.ts` | covered |
| `ComputeService.CreateSnapshot` | `POST /api/v1/compute/vms/{id}/snapshots` | `(dashboard)/compute/snapshots/page.tsx` | - | `real-server/compute.spec.ts` | covered |
| `ComputeService.RestoreSnapshot` | `POST /api/v1/compute/vms/{id}/snapshots/{snapshotId}/restore` | `(dashboard)/compute/snapshots/page.tsx` | - | `real-server/compute-port.spec.ts` | covered |
| `ComputeService.DeleteSnapshot` | `DELETE /api/v1/compute/vms/{id}/snapshots/{snapshotId}` | `(dashboard)/compute/snapshots/page.tsx` | - | `real-server/compute-port.spec.ts` | covered |
| `ComputeService.ListSnapshots` | `GET /api/v1/compute/vms/{id}/snapshots` | `(dashboard)/compute/snapshots/page.tsx`<br>`(dashboard)/compute/vms/[id]/page.tsx` | - | `real-server/compute-port.spec.ts`<br>`real-server/compute.spec.ts` | covered |
| `ComputeService.GetSnapshot` | `GET /api/v1/compute/vms/{id}/snapshots/{snapshotId}` | `(dashboard)/compute/snapshots/[snapshotId]/page.tsx` | - | `real-server/compute.spec.ts` | covered |
| `ComputeService.MigrateVM` | `POST /api/v1/compute/vms/{id}/migrate` | `(dashboard)/compute/vms/[id]/page.tsx` | - | `real-server/compute-vm-detail.spec.ts` | covered |
| `ComputeService.PrepareMigration` | `POST /api/v1/compute/migrations/prepare` | `(dashboard)/compute/migrations/page.tsx` | - | `real-server/compute-migrations.spec.ts` | covered |
| `ComputeService.FinalizeMigration` | `POST /api/v1/compute/migrations/{receiverId}/finalize` | `(dashboard)/compute/migrations/page.tsx` | - | `real-server/compute-migrations.spec.ts` | covered |
| `ComputeService.CreateContainer` | `POST /api/v1/compute/containers` | `(dashboard)/compute/containers/page.tsx` | - | `real-server/compute-port.spec.ts` | covered |
| `ComputeService.StartContainer` | `POST /api/v1/compute/containers/{id}/start` | `(dashboard)/compute/containers/page.tsx` | - | `real-server/compute-port.spec.ts` | covered |
| `ComputeService.StopContainer` | `POST /api/v1/compute/containers/{id}/stop` | `(dashboard)/compute/containers/page.tsx` | - | `real-server/compute-port.spec.ts` | covered |
| `ComputeService.DeleteContainer` | `DELETE /api/v1/compute/containers/{id}` | `(dashboard)/compute/containers/page.tsx` | - | `real-server/compute-port.spec.ts` | covered |
| `ComputeService.GetContainer` | `GET /api/v1/compute/containers/{id}` | `(dashboard)/compute/containers/[id]/page.tsx` | - | `real-server/compute-containers.spec.ts` | gated-off: the CI test daemon refuses CreateContainer, so the live container tests skip |
| `ComputeService.ListContainers` | `GET /api/v1/compute/containers` | `(dashboard)/compute/containers/page.tsx` | - | `real-server/compute-port.spec.ts` | covered |
| `ComputeService.AttachContainer` | - | - | - | - | not-UI: streaming plumbing |
| `ComputeService.ExecContainer` | `POST /api/v1/compute/containers/{id}/exec` | `(dashboard)/compute/containers/[id]/page.tsx` | - | `real-server/compute-containers.spec.ts` | gated-off: the CI test daemon refuses CreateContainer, so the live container tests skip |
| `ComputeService.GetContainerLogs` | - | - | - | - | not-UI: streaming plumbing |
| `ComputeService.ReadContainerLogs` | `GET /api/v1/compute/containers/{id}/logs` | - | - | - | missing |
| `ComputeService.GetContainerMetrics` | `GET /api/v1/compute/containers/{id}/metrics` | `(dashboard)/compute/containers/[id]/page.tsx` | - | `real-server/compute-containers.spec.ts` | gated-off: the CI test daemon refuses CreateContainer, so the live container tests skip |
| `ComputeService.AttestVM` | `POST /api/v1/compute/vms/{id}/attest` | `(dashboard)/compute/vms/[id]/page.tsx` | - | `real-server/compute-vm-detail.spec.ts` | covered |
| `ComputeService.VerifyVMAttestation` | `POST /api/v1/compute/vms/{id}/attest/verify` | `(dashboard)/compute/vms/[id]/page.tsx` | - | `real-server/compute-vm-detail.spec.ts` | covered |
| `ComputeService.AttestContainer` | `POST /api/v1/compute/containers/{id}/attest` | `(dashboard)/compute/containers/[id]/page.tsx` | - | `real-server/compute-containers.spec.ts` | gated-off: the CI test daemon refuses CreateContainer, so the live container tests skip |

The two log routes answer one page of a log. The query takes `since` and `until`
(RFC 3339), `lines` and `cursor`, and for a container `stdout` and `stderr`. The
`payload` of the answer has `entries`, `nextCursor` and `end`. A page has 500
lines unless `lines` names another number from 1 to 5,000, and at most 1 MiB. A
cursor whose position is gone answers 400 and names the oldest one left. The
routes need the `admin` role and, when the session middleware checks scopes,
`vm:read` for a VM and `container:read` for a container. The rules of a page are
in [`docs/compute/api.md`](../compute/api.md#logs-are-read-in-pages).

### ConfigDeliveryService (`configdelivery.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `ConfigDeliveryService.GetNonce` | `GET /api/v1/provisioning/config/nonce` | - | - | - | not-UI: device-side pre-enrollment protocol |
| `ConfigDeliveryService.FetchConfig` | `POST /api/v1/provisioning/config` | - | - | - | not-UI: device-side pre-enrollment protocol |
| `ConfigDeliveryService.SignDigest` | `POST /api/v1/provisioning/sign` | - | - | - | not-UI: device-side pre-enrollment protocol |
| `ConfigDeliveryService.PollSession` | `GET /api/v1/provisioning/sessions/{sessionID}/poll` | - | - | - | not-UI: device-side pre-enrollment protocol |
| `ConfigDeliveryService.FulfillSession` | `POST /api/v1/provisioning/sessions/{sessionID}/fulfill` | `(dashboard)/provisioning/sessions/[sessionId]/page.tsx` | - | `real-server/provisioning-sessions.spec.ts` | covered |
| `ConfigDeliveryService.ListSessions` | `GET /api/v1/provisioning/sessions` | `(dashboard)/provisioning/sessions/page.tsx` | - | `real-server/provisioning-sessions.spec.ts` | covered |
| `ConfigDeliveryService.GetSession` | `GET /api/v1/provisioning/sessions/{sessionID}` | `(dashboard)/provisioning/sessions/[sessionId]/page.tsx` | - | `real-server/provisioning-sessions.spec.ts` | covered |

### PlatformDaemon (`daemon.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `PlatformDaemon.GetStatus` | `GET /api/v1/platform/status` | `(dashboard)/platform/health/page.tsx` | `Dashboard.svelte` | `real-server/platform-daemon.spec.ts` | covered |
| `PlatformDaemon.GetHealth` | `GET /api/v1/platform/health` | `(dashboard)/dashboard/page.tsx`<br>`(dashboard)/platform/events/page.tsx`<br>`(dashboard)/platform/health/page.tsx` (+2) | `Dashboard.svelte` | `real-server/auth-port.spec.ts`<br>`real-server/dashboard.spec.ts`<br>`platform.spec.ts` (+1) | covered |
| `PlatformDaemon.Liveness` | `GET /api/v1/platform/liveness` | `(dashboard)/platform/health/page.tsx` | - | `real-server/platform-daemon.spec.ts` | covered |
| `PlatformDaemon.Readiness` | `GET /api/v1/platform/readiness` | `(dashboard)/platform/health/page.tsx` | - | `real-server/platform-daemon.spec.ts` | covered |
| `PlatformDaemon.Shutdown` | `POST /api/v1/platform/shutdown` | `(dashboard)/platform/health/page.tsx` | - | `real-server/platform-daemon.spec.ts` | covered |
| `PlatformDaemon.GetVersion` | `GET /api/v1/platform/version` | `(dashboard)/platform/health/page.tsx` | `Dashboard.svelte` | `real-server/platform-daemon.spec.ts` | covered |
| `PlatformDaemon.GetConfig` | `GET /api/v1/platform/config` | `(dashboard)/platform/config/page.tsx` | - | `real-server/platform-config.spec.ts` | covered |
| `PlatformDaemon.UpdateConfig` | `PUT /api/v1/platform/config/sections/{section}` | `(dashboard)/platform/config/page.tsx` | - | `real-server/platform-config.spec.ts` | covered |
| `PlatformDaemon.ReloadConfig` | `POST /api/v1/platform/config/reload` | `(dashboard)/platform/config/page.tsx` | - | `real-server/platform-config.spec.ts` | covered |
| `PlatformDaemon.GetServiceStatus` | `GET /api/v1/platform/services/{service}` | `(dashboard)/platform/services/page.tsx` | - | `real-server/platform-daemon.spec.ts` | covered |
| `PlatformDaemon.ListServices` | `GET /api/v1/platform/services` | `(dashboard)/platform/services/page.tsx` | `Dashboard.svelte` | `real-server/platform-daemon.spec.ts` | covered |
| `PlatformDaemon.StreamEvents` | - | - | - | - | not-UI: streaming plumbing |
| `PlatformDaemon.StreamLogs` | `GET /api/v1/platform/logs/stream` | - | - | - | not-UI: streaming plumbing |
| `PlatformDaemon.StreamMetrics` | - | - | - | - | not-UI: streaming plumbing |
| `PlatformDaemon.ListEntityTypes` | `GET /api/v1/platform/entity-types` | `(dashboard)/platform/health/page.tsx` | - | `real-server/platform-daemon.spec.ts` | covered |
| `PlatformDaemon.DumpEntityType` | - | - | - | - | not-UI: streaming plumbing |

### DeviceService (`device.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `DeviceService.CreateDevice` | `POST /api/v1/platform/devices` | `(dashboard)/devices/page.tsx` | - | `real-server/attestation-reports.spec.ts`<br>`real-server/dashboard.spec.ts`<br>`real-server/devices-port.spec.ts` | covered |
| `DeviceService.GetDevice` | `GET /api/v1/platform/devices/{id:[0-9]+}` | `(dashboard)/devices/[id]/page.tsx` | - | `real-server/attest-cert-record.spec.ts`<br>`real-server/attestation-reports.spec.ts`<br>`real-server/devices-port.spec.ts` | covered |
| `DeviceService.UpdateDevice` | `PUT /api/v1/platform/devices/{id:[0-9]+}` | `(dashboard)/devices/[id]/page.tsx` | - | `real-server/devices.spec.ts` | covered |
| `DeviceService.DeleteDevice` | `DELETE /api/v1/platform/devices/{id:[0-9]+}` | `(dashboard)/devices/[id]/page.tsx`<br>`(dashboard)/devices/page.tsx` | - | `real-server/attest-cert-record.spec.ts`<br>`real-server/attestation-reports.spec.ts`<br>`real-server/dashboard.spec.ts` (+1) | covered |
| `DeviceService.ListDevices` | `GET /api/v1/platform/devices` | `(dashboard)/dashboard/page.tsx`<br>`(dashboard)/devices/idevid/page.tsx`<br>`(dashboard)/devices/page.tsx` | - | `real-server/attestation-reports.spec.ts`<br>`real-server/auth-port.spec.ts`<br>`real-server/dashboard.spec.ts` (+2) | covered |
| `DeviceService.FindDeviceBySerial` | `GET /api/v1/platform/devices/serial/{serial}` | `(dashboard)/devices/page.tsx` | - | `real-server/devices.spec.ts` | covered |
| `DeviceService.CountDevices` | `GET /api/v1/platform/devices/count` | `(dashboard)/devices/page.tsx` | - | `real-server/devices.spec.ts` | covered |
| `DeviceService.CreateProfile` | `POST /api/v1/device/profiles` | `(dashboard)/devices/profiles/page.tsx`<br>`(dashboard)/provisioning/sessions/[sessionId]/page.tsx` | - | `real-server/device-profiles-port.spec.ts` | covered |
| `DeviceService.GetProfile` | `GET /api/v1/device/profiles/{id:[0-9]+}` | - | - | - | missing |
| `DeviceService.UpdateProfile` | `PUT /api/v1/device/profiles/{id:[0-9]+}` | `(dashboard)/devices/profiles/page.tsx` | - | `real-server/device-profiles.spec.ts` | covered |
| `DeviceService.DeleteProfile` | `DELETE /api/v1/device/profiles/{id:[0-9]+}` | `(dashboard)/devices/profiles/page.tsx` | - | `real-server/device-profiles-port.spec.ts` | covered |
| `DeviceService.ListProfiles` | `GET /api/v1/device/profiles` | `(dashboard)/devices/profiles/page.tsx` | - | `real-server/device-profiles-port.spec.ts` | covered |
| `DeviceService.FindProfileByMACAddress` | `GET /api/v1/device/profiles/mac/{mac}` | `(dashboard)/devices/profiles/page.tsx` | - | `real-server/device-lookup.spec.ts` | covered |
| `DeviceService.FindProfileBySerial` | `GET /api/v1/device/profiles/serial/{serial}` | `(dashboard)/devices/profiles/page.tsx` | - | `real-server/device-lookup.spec.ts` | covered |
| `DeviceService.FindMatchingProfile` | `POST /api/v1/device/profiles/match` | `(dashboard)/devices/profiles/page.tsx` | - | `real-server/device-lookup.spec.ts` | covered |
| `DeviceService.CountProfiles` | `GET /api/v1/device/profiles/count` | `(dashboard)/devices/profiles/page.tsx` | - | `real-server/device-profiles.spec.ts` | covered |
| `DeviceService.ActivateDevice` | `POST /api/v1/device/activate-json` | `(dashboard)/devices/[id]/page.tsx` | - | `real-server/device-activate.spec.ts` | covered |
| `DeviceService.AttestDevice` | `POST /api/v1/platform/devices/{id}/attest` | `(dashboard)/devices/[id]/page.tsx` | - | `real-server/device-attestation.spec.ts` | covered |
| `DeviceService.IssueAttestationChallenge` | `POST /api/v1/platform/devices/{id}/attest/challenge` | - | - | - | unmapped |
| `DeviceService.RecordAttestationCertificate` | `POST /api/v1/platform/devices/{id:[0-9]+}/attest-cert/record` | `(dashboard)/devices/[id]/page.tsx` | - | `real-server/device-attestation.spec.ts` | covered |
| `DeviceService.DisableDevice` | `POST /api/v1/platform/devices/{id:[0-9]+}/disable` | `(dashboard)/devices/[id]/page.tsx`<br>`(dashboard)/devices/page.tsx` | - | `real-server/attest-cert-record.spec.ts`<br>`real-server/attestation-reports.spec.ts`<br>`real-server/dashboard.spec.ts` (+1) | covered |
| `DeviceService.EnableDevice` | `POST /api/v1/platform/devices/{id:[0-9]+}/enable` | `(dashboard)/devices/[id]/page.tsx`<br>`(dashboard)/devices/page.tsx` | - | `real-server/attest-cert-record.spec.ts`<br>`real-server/attestation-reports.spec.ts`<br>`real-server/dashboard.spec.ts` (+1) | covered |
| `DeviceService.BootCertificate` | `POST /api/v1/device/boot/certificate` | - | - | - | not-UI: machine-facing diskless boot route |
| `DeviceService.BootDelivery` | `POST /api/v1/device/boot` | - | - | - | not-UI: machine-facing diskless boot route (mTLS) |
| `DeviceService.CreateTemplate` | `POST /api/v1/device/templates` | `(dashboard)/devices/templates/page.tsx` | - | `real-server/device-templates.spec.ts` | covered |
| `DeviceService.GetTemplate` | `GET /api/v1/device/templates/{id:[0-9]+}` | `(dashboard)/devices/templates/[id]/create-profile/page.tsx`<br>`(dashboard)/devices/templates/[id]/page.tsx` | - | `real-server/device-templates.spec.ts` | covered |
| `DeviceService.ListTemplates` | `GET /api/v1/device/templates` | `(dashboard)/devices/templates/page.tsx`<br>`(dashboard)/provisioning/sessions/[sessionId]/page.tsx`<br>`(dashboard)/provisioning/sessions/page.tsx` | - | `real-server/provisioning-sessions.spec.ts` | covered |
| `DeviceService.UpdateTemplate` | `PUT /api/v1/device/templates/{id:[0-9]+}` | `(dashboard)/devices/templates/[id]/edit/page.tsx` | - | `real-server/device-templates.spec.ts` | covered |
| `DeviceService.DeleteTemplate` | `DELETE /api/v1/device/templates/{id:[0-9]+}` | `(dashboard)/devices/templates/[id]/page.tsx`<br>`(dashboard)/devices/templates/page.tsx` | - | `real-server/device-templates.spec.ts` | covered |
| `DeviceService.CreateProfileFromTemplate` | `POST /api/v1/device/templates/{id:[0-9]+}/create-profile` | `(dashboard)/devices/templates/[id]/create-profile/page.tsx`<br>`(dashboard)/provisioning/sessions/[sessionId]/page.tsx` | - | `real-server/device-templates.spec.ts` | covered |
| `DeviceService.FindConfigForDevice` | `GET /api/v1/device/profiles/find-config` | `(dashboard)/devices/lookup/page.tsx` | - | `real-server/device-find-config.spec.ts` | covered |
| `DeviceService.AssignProfileToDevice` | `POST /api/v1/device/profiles/{id:[0-9]+}/assign` | `(dashboard)/devices/profiles/page.tsx` | - | `real-server/device-profile-assign.spec.ts` | covered |
| `DeviceService.UnassignProfileFromDevice` | `POST /api/v1/device/profiles/{id:[0-9]+}/unassign` | `(dashboard)/devices/profiles/page.tsx` | - | `real-server/device-profile-assign.spec.ts` | covered |

### EABService (`eab.proto`)

The platformctl binding (`EABBinding.Capabilities`, `cmd/platformctl/bindings_eab.go`)
returns the EAB operations in the server's `GET /api/v1/capabilities` list and has
no list of its own: a disabled operation carries the server's reason, and one the
server lacks is absent. The list is REST only, so on any other connection the call
returns an error and the view has no operation to offer.

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `EABService.CreateCredential` | `POST /api/v1/eab/credentials` | `(dashboard)/ca/eab/page.tsx` | `views/EABCredentials.svelte` | `real-server/eab.spec.ts` | partial |
| `EABService.GetCredential` | `GET /api/v1/eab/credentials/{id:[0-9]+}` | `(dashboard)/ca/eab/page.tsx` | `views/EABCredentials.svelte` | `real-server/eab.spec.ts` | partial |
| `EABService.GetCredentialByKeyID` | `GET /api/v1/eab/credentials/key/{key}` | `(dashboard)/ca/eab/page.tsx` | `views/EABCredentials.svelte` | `real-server/eab.spec.ts` | partial |
| `EABService.ListCredentials` | `GET /api/v1/eab/credentials` | `(dashboard)/ca/eab/page.tsx` | `views/EABCredentials.svelte` | `real-server/eab.spec.ts` | partial |
| `EABService.RevokeCredential` | `POST /api/v1/eab/credentials/{id:[0-9]+}/revoke` | `(dashboard)/ca/eab/page.tsx` | `views/EABCredentials.svelte` | `real-server/eab.spec.ts` | partial |
| `EABService.ValidateCredential` | `POST /api/v1/eab/credentials/validate` | `(dashboard)/ca/eab/page.tsx` | `views/EABCredentials.svelte` | `real-server/eab.spec.ts` | partial |
| `EABService.DeleteCredential` | `DELETE /api/v1/eab/credentials/{id:[0-9]+}` | `(dashboard)/ca/eab/page.tsx` | `views/EABCredentials.svelte` | `real-server/eab.spec.ts` | partial |
| `EABService.GetCredentialQRCode` | `GET /api/v1/eab/credentials/{id:[0-9]+}/qrcode` | `(dashboard)/ca/eab/page.tsx` | `views/EABCredentials.svelte` | `real-server/eab.spec.ts` | partial |
| `EABService.GetEnrollmentURL` | `GET /api/v1/eab/credentials/{id:[0-9]+}/url` | `(dashboard)/ca/eab/page.tsx` | `views/EABCredentials.svelte` | `real-server/eab.spec.ts` | partial |
| `EABService.MarkCredentialUsed` | `POST /api/v1/eab/credentials/{id:[0-9]+}/used` | `(dashboard)/ca/eab/page.tsx` | `views/EABCredentials.svelte` | `real-server/eab.spec.ts` | partial |
| `EABService.CleanupExpiredCredentials` | `POST /api/v1/eab/credentials/cleanup` | `(dashboard)/ca/eab/page.tsx` | `views/EABCredentials.svelte` | `real-server/eab.spec.ts` | partial |

### FIDO2Service (`fido2.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `FIDO2Service.ListDevices` | - | - | - | - | not-UI: host-local hardware token |
| `FIDO2Service.WaitDevice` | - | - | - | - | not-UI: host-local hardware token |
| `FIDO2Service.Info` | - | - | - | - | not-UI: host-local hardware token |
| `FIDO2Service.Register` | - | - | - | - | not-UI: host-local hardware token |
| `FIDO2Service.Authenticate` | - | - | - | - | not-UI: host-local hardware token |

### GatewayService (`gateway.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `GatewayService.GetGatewayStatus` | `GET /api/v1/gateway/status` | `(dashboard)/networking/gateway/page.tsx` | - | `networking.spec.ts` | covered |
| `GatewayService.SetGatewayMode` | `POST /api/v1/gateway/mode` | - | - | - | missing |
| `GatewayService.GetGatewaySnapshot` | `GET /api/v1/gateway/state/{id}` | - | - | - | missing |
| `GatewayService.ListGatewaySnapshots` | `GET /api/v1/gateway/state` | - | - | - | missing |
| `GatewayService.GetGatewayAdmittedVTEP` | `GET /api/v1/sdn/gateway/overlay/vteps/{vtep}` | - | - | - | missing |
| `GatewayService.ListGatewayAdmittedVTEPs` | `GET /api/v1/sdn/gateway/overlay/vteps` | - | - | - | missing |
| `GatewayService.GetBGPStatus` | `GET /api/v1/gateway/bgp/status` | `(dashboard)/networking/gateway/page.tsx` | - | `networking.spec.ts` | covered |
| `GatewayService.ListBGPPeers` | `GET /api/v1/gateway/bgp/peers` | `(dashboard)/networking/gateway/page.tsx` | - | `real-server/gateway.spec.ts` | gated-off: BGP speaker not wired into platformd (docs/gateway/api.md §3) |
| `GatewayService.AnnouncePrefix` | `POST /api/v1/gateway/bgp/prefixes` | `(dashboard)/networking/gateway/page.tsx` | - | `real-server/gateway.spec.ts` | gated-off: BGP speaker not wired into platformd (docs/gateway/api.md §3) |
| `GatewayService.WithdrawPrefix` | `DELETE /api/v1/gateway/bgp/prefixes` | `(dashboard)/networking/gateway/page.tsx` | - | `real-server/gateway.spec.ts` | gated-off: BGP speaker not wired into platformd (docs/gateway/api.md §3) |
| `GatewayService.ListAnnouncedPrefixes` | `GET /api/v1/gateway/bgp/prefixes` | `(dashboard)/networking/gateway/page.tsx` | - | `networking.spec.ts` | covered |
| `GatewayService.CreateIPAMPool` | `POST /api/v1/sdn/gateway/ipam/pools` | `(dashboard)/networking/gateway/page.tsx` (read-only) | - | - | partial |
| `GatewayService.GetIPAMPool` | `GET /api/v1/sdn/gateway/ipam/pools/{id}` | - | - | - | missing |
| `GatewayService.UpdateIPAMPool` | `PUT /api/v1/sdn/gateway/ipam/pools/{id}` | `(dashboard)/networking/gateway/page.tsx` (read-only) | - | - | partial |
| `GatewayService.DeleteIPAMPool` | `DELETE /api/v1/sdn/gateway/ipam/pools/{id}` | `(dashboard)/networking/gateway/page.tsx` (read-only) | - | - | partial |
| `GatewayService.ListIPAMPools` | `GET /api/v1/gateway/ipam/pools` | `(dashboard)/networking/gateway/page.tsx` | - | `networking.spec.ts` | covered |
| `GatewayService.AllocateIP` | `POST /api/v1/gateway/ipam/allocations` | `(dashboard)/networking/gateway/page.tsx` | - | `real-server/gateway.spec.ts` | covered |
| `GatewayService.ReleaseIP` | `DELETE /api/v1/gateway/ipam/allocations` | `(dashboard)/networking/gateway/page.tsx` | - | `real-server/gateway.spec.ts` | covered |
| `GatewayService.ListAllocations` | `GET /api/v1/gateway/ipam/allocations` | `(dashboard)/networking/gateway/page.tsx` | - | `real-server/gateway.spec.ts` | covered |
| `GatewayService.AddVIP` | - | - | - | - | missing |
| `GatewayService.RemoveVIP` | - | - | - | - | missing |
| `GatewayService.GetVIP` | - | - | - | - | missing |
| `GatewayService.ListVIPs` | - | - | - | - | missing |
| `GatewayService.SetVIPBackends` | - | - | - | - | missing |
| `GatewayService.GetLBStatus` | - | - | - | - | missing |
| `GatewayService.GetNAT64Status` | - | - | - | - | missing |
| `GatewayService.GetPerfFlows` | - | - | - | - | missing |
| `GatewayService.GetPerfDatapath` | - | - | - | - | missing |
| `GatewayService.GetPerfConntrack` | - | - | - | - | missing |

### PlatformIAMService (`iam.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `PlatformIAMService.CreateUser` | `POST /api/v1/iam/users` | `(dashboard)/iam/users/page.tsx` | - | `real-server/dashboard.spec.ts`<br>`real-server/iam-users-port.spec.ts` | covered |
| `PlatformIAMService.GetUser` | `GET /api/v1/iam/users/{id}` | `(dashboard)/iam/users/[id]/page.tsx` | - | `real-server/iam-users-port.spec.ts` | covered |
| `PlatformIAMService.ListUsers` | `GET /api/v1/iam/users` | `(dashboard)/dashboard/page.tsx`<br>`(dashboard)/iam/users/page.tsx`<br>`(dashboard)/tenant/members/page.tsx` (+1) | - | `real-server/auth-port.spec.ts`<br>`real-server/dashboard.spec.ts`<br>`real-server/iam-users-port.spec.ts` (+2) | covered |
| `PlatformIAMService.UpdateUser` | `PUT /api/v1/iam/users/{id}` | `(dashboard)/iam/users/[id]/page.tsx`<br>`(dashboard)/iam/users/page.tsx` | - | `real-server/dashboard.spec.ts`<br>`real-server/iam-users-port.spec.ts` | covered |
| `PlatformIAMService.DeleteUser` | `DELETE /api/v1/iam/users/{id}` | `(dashboard)/iam/users/page.tsx`<br>`(dashboard)/tenant/members/page.tsx` | - | `real-server/dashboard.spec.ts`<br>`real-server/iam-users-port.spec.ts`<br>`tenant-management.spec.ts` | covered |
| `PlatformIAMService.CreateRole` | `POST /api/v1/iam/roles` | `(dashboard)/iam/roles/new/page.tsx`<br>`(dashboard)/iam/users/[id]/page.tsx`<br>`(dashboard)/tenant/members/page.tsx` | - | `real-server/iam-access-port.spec.ts`<br>`tenant-management.spec.ts` | covered |
| `PlatformIAMService.GetRole` | `GET /api/v1/iam/roles/{id}` | `(dashboard)/iam/roles/[id]/page.tsx` | - | `real-server/iam-access-port.spec.ts` | covered |
| `PlatformIAMService.ListRoles` | `GET /api/v1/iam/roles` | `(dashboard)/iam/permissions/page.tsx`<br>`(dashboard)/iam/roles/page.tsx`<br>`(dashboard)/iam/users/[id]/page.tsx` (+1) | - | `real-server/dashboard.spec.ts`<br>`real-server/iam-access-port.spec.ts` | covered |
| `PlatformIAMService.UpdateRole` | `PUT /api/v1/iam/roles/{id}` | `(dashboard)/iam/roles/[id]/page.tsx` | - | `real-server/iam-access-port.spec.ts` | covered |
| `PlatformIAMService.DeleteRole` | `DELETE /api/v1/iam/roles/{id}` | `(dashboard)/iam/roles/page.tsx`<br>`(dashboard)/iam/users/[id]/page.tsx` | - | `real-server/iam-access-port.spec.ts` | covered |
| `PlatformIAMService.AssignRole` | `POST /api/v1/iam/users/{id}/roles/{role}` | `(dashboard)/iam/users/[id]/page.tsx`<br>`(dashboard)/tenant/members/page.tsx` | - | `real-server/iam-access-port.spec.ts`<br>`tenant-management.spec.ts` | covered |
| `PlatformIAMService.RevokeRole` | `DELETE /api/v1/iam/users/{id}/roles/{role}` | `(dashboard)/iam/users/[id]/page.tsx` | - | `real-server/iam-access-port.spec.ts` | covered |
| `PlatformIAMService.CreateGroup` | `POST /api/v1/iam/groups` | `(dashboard)/iam/groups/new/page.tsx` | - | - | partial |
| `PlatformIAMService.GetGroup` | `GET /api/v1/iam/groups/{id}` | `(dashboard)/iam/groups/[id]/page.tsx` | - | - | partial |
| `PlatformIAMService.ListGroups` | `GET /api/v1/iam/groups` | `(dashboard)/iam/groups/page.tsx`<br>`(dashboard)/iam/permissions/page.tsx` | - | `real-server/iam-access-port.spec.ts` | covered |
| `PlatformIAMService.UpdateGroup` | `PUT /api/v1/iam/groups/{id}` | `(dashboard)/iam/groups/[id]/page.tsx`<br>`(dashboard)/iam/groups/new/page.tsx`<br>`(dashboard)/iam/groups/page.tsx` (+1) (read-only) | - | - | partial |
| `PlatformIAMService.DeleteGroup` | `DELETE /api/v1/iam/groups/{id}` | `(dashboard)/iam/groups/[id]/page.tsx`<br>`(dashboard)/iam/groups/page.tsx` | - | `real-server/iam-access-port.spec.ts` | covered |
| `PlatformIAMService.AddGroupMember` | `POST /api/v1/iam/groups/{id}/members/{user}` | `(dashboard)/iam/groups/[id]/group-detail-client.tsx` | - | `real-server/iam-groups-members.spec.ts` | blocked: integration |
| `PlatformIAMService.RemoveGroupMember` | `DELETE /api/v1/iam/groups/{id}/members/{user}` | `(dashboard)/iam/groups/[id]/group-detail-client.tsx` | - | `real-server/iam-groups-members.spec.ts` | blocked: integration |
| `PlatformIAMService.CheckPermission` | `POST /api/v1/iam/permissions/check` | `(dashboard)/iam/permissions/page.tsx` | - | `real-server/iam-groups-members.spec.ts` | blocked: integration |
| `PlatformIAMService.CreateToken` | - | - | - | - | missing |
| `PlatformIAMService.RevokeToken` | - | - | - | - | missing |
| `PlatformIAMService.VerifyToken` | `POST /api/v1/iam/tokens/verify` | - | - | - | missing |
| `PlatformIAMService.CreateTenant` | `POST /api/v1/iam/tenants` | `(dashboard)/iam/tenants/page.tsx` | - | `real-server/iam-groups-members.spec.ts` | covered |
| `PlatformIAMService.GetTenant` | `GET /api/v1/iam/tenants/{tenant}` | - | - | - | missing |
| `PlatformIAMService.ListTenants` | `GET /api/v1/iam/tenants` | `(dashboard)/iam/tenants/page.tsx` | - | `real-server/iam-groups-members.spec.ts` | covered |
| `PlatformIAMService.UpdateTenant` | `PUT /api/v1/iam/tenants/{tenant}` | - | - | - | missing |
| `PlatformIAMService.DeleteTenant` | `DELETE /api/v1/iam/tenants/{tenant}` | `(dashboard)/iam/tenants/page.tsx` | - | `real-server/iam-groups-members.spec.ts` | covered |
| `PlatformIAMService.CreatePolicy` | `POST /api/v1/iam/policies` | `(dashboard)/iam/policies/new/page.tsx` | - | `real-server/iam-policies-apps.spec.ts` | covered |
| `PlatformIAMService.GetPolicy` | `GET /api/v1/iam/policies/{id}` | `(dashboard)/iam/policies/[name]/page.tsx` | - | `real-server/iam-policies-apps.spec.ts` | covered |
| `PlatformIAMService.ListPolicies` | `GET /api/v1/iam/policies` | `(dashboard)/iam/permissions/page.tsx`<br>`(dashboard)/iam/policies/page.tsx` | - | `real-server/iam-access-port.spec.ts` | covered |
| `PlatformIAMService.UpdatePolicy` | `PUT /api/v1/iam/policies/{id}` | `(dashboard)/iam/policies/[name]/page.tsx` | - | `real-server/iam-policies-apps.spec.ts` | blocked: integration |
| `PlatformIAMService.DeletePolicy` | `DELETE /api/v1/iam/policies/{id}` | `(dashboard)/iam/policies/[name]/page.tsx`<br>`(dashboard)/iam/policies/page.tsx` | - | `real-server/iam-access-port.spec.ts` | covered |
| `PlatformIAMService.ValidatePolicy` | `POST /api/v1/iam/policies/validate` | `(dashboard)/iam/policies/[name]/page.tsx` | - | `real-server/iam-policies-apps.spec.ts` | blocked: integration |
| `PlatformIAMService.TestPolicy` | `POST /api/v1/iam/policies/test` | `(dashboard)/iam/policies/[name]/page.tsx` | - | `real-server/iam-policies-apps.spec.ts` | blocked: integration |
| `PlatformIAMService.RegisterApp` | `POST /api/v1/iam/apps` | `(dashboard)/iam/apps/new/page.tsx`<br>`(dashboard)/iam/tokens/page.tsx` | - | `real-server/iam-apps-port.spec.ts` | covered |
| `PlatformIAMService.GetApp` | `GET /api/v1/iam/apps/{id}` | `(dashboard)/iam/apps/[clientId]/page.tsx` | - | `real-server/iam-policies-apps.spec.ts` | covered |
| `PlatformIAMService.ListApps` | `GET /api/v1/iam/apps` | `(dashboard)/iam/apps/page.tsx`<br>`(dashboard)/iam/tokens/page.tsx` | - | `real-server/iam-apps-port.spec.ts` | covered |
| `PlatformIAMService.UpdateApp` | `PUT /api/v1/iam/apps/{id}` | `(dashboard)/iam/apps/[clientId]/page.tsx` | - | `real-server/iam-policies-apps.spec.ts` | blocked: integration |
| `PlatformIAMService.DeleteApp` | `DELETE /api/v1/iam/apps/{id}` | `(dashboard)/iam/apps/[clientId]/page.tsx`<br>`(dashboard)/iam/apps/page.tsx`<br>`(dashboard)/iam/tokens/page.tsx` | - | `real-server/iam-apps-port.spec.ts` | covered |
| `PlatformIAMService.RotateAppSecret` | `POST /api/v1/iam/apps/{id}/rotate` | `(dashboard)/iam/apps/page.tsx`<br>`(dashboard)/iam/tokens/page.tsx` | - | `real-server/iam-tokens-port.spec.ts` | blocked: integration |

### IDevIDService (`idevid.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `IDevIDService.GenerateIDevID` | `POST /api/v1/idevid/generate` | `(dashboard)/devices/idevid/[id]/page.tsx`<br>`(dashboard)/devices/idevid/page.tsx` | - | `real-server/device-idevid-port.spec.ts` | covered |
| `IDevIDService.GetIDevIDInfo` | `GET /api/v1/idevid/info` | `(dashboard)/devices/idevid/[id]/page.tsx`<br>`(dashboard)/tpm/keys/page.tsx`<br>`(dashboard)/tpm/status/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `IDevIDService.HasIDevID` | `GET /api/v1/idevid/exists` | `(dashboard)/devices/idevid/identity/page.tsx` | `Identity.svelte` | `real-server/idevid-identity.spec.ts` | covered |
| `IDevIDService.DeleteIDevID` | `DELETE /api/v1/idevid` | `(dashboard)/devices/idevid/[id]/page.tsx`<br>`(dashboard)/devices/idevid/page.tsx` | - | `real-server/device-idevid-port.spec.ts` | covered |
| `IDevIDService.GenerateIAK` | `POST /api/v1/idevid/iak/generate` | `(dashboard)/devices/idevid/iak/page.tsx` | `Identity.svelte` | `real-server/idevid-iak.spec.ts` | covered |
| `IDevIDService.GetIAKInfo` | `GET /api/v1/idevid/iak` | `(dashboard)/tpm/keys/page.tsx`<br>`(dashboard)/tpm/status/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `IDevIDService.HasIAK` | `GET /api/v1/idevid/iak/exists` | `(dashboard)/devices/idevid/iak/page.tsx` | `Identity.svelte` | `real-server/idevid-iak.spec.ts` | covered |
| `IDevIDService.DeleteIAK` | `DELETE /api/v1/idevid/iak` | `(dashboard)/devices/idevid/iak/page.tsx` | - | `real-server/idevid-iak.spec.ts` | covered |
| `IDevIDService.CreateIDevIDCSR` | `POST /api/v1/idevid/csr` | `(dashboard)/devices/idevid/page.tsx` | - | `real-server/device-idevid-port.spec.ts` | covered |
| `IDevIDService.CreateIAKCSR` | `POST /api/v1/idevid/iak/csr` | `(dashboard)/devices/idevid/iak/page.tsx` | `Identity.svelte` | `real-server/idevid-iak.spec.ts` | covered |
| `IDevIDService.CreateLDevID` | `POST /api/v1/idevid/ldevid` | `(dashboard)/devices/idevid/identity/page.tsx` | `Identity.svelte` | `real-server/idevid-identity.spec.ts` | covered |
| `IDevIDService.InstallIDevIDCertificate` | `POST /api/v1/idevid/certificate` | `(dashboard)/devices/idevid/identity/page.tsx` | `Identity.svelte` | `real-server/idevid-identity.spec.ts` | covered |
| `IDevIDService.InstallIAKCertificate` | `POST /api/v1/idevid/iak/certificate` | `(dashboard)/devices/idevid/iak/page.tsx` | `Identity.svelte` | `real-server/idevid-iak.spec.ts` | covered |
| `IDevIDService.GetIDevIDCertificate` | `GET /api/v1/idevid/certificate` | `(dashboard)/devices/idevid/[id]/page.tsx`<br>`(dashboard)/devices/idevid/page.tsx`<br>`(dashboard)/tpm/keys/page.tsx` | - | `real-server/device-idevid-port.spec.ts`<br>`tpm-attestation.spec.ts` | covered |
| `IDevIDService.GetIAKCertificate` | `GET /api/v1/idevid/iak/certificate` | `(dashboard)/tpm/keys/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `IDevIDService.DeleteIDevIDCertificate` | `DELETE /api/v1/idevid/certificate` | `(dashboard)/devices/idevid/[id]/page.tsx`<br>`(dashboard)/devices/idevid/page.tsx` | - | `real-server/device-idevid-port.spec.ts` | covered |
| `IDevIDService.DeleteIAKCertificate` | `DELETE /api/v1/idevid/iak/certificate` | `(dashboard)/devices/idevid/iak/page.tsx`<br>`(dashboard)/tpm/keys/page.tsx` (read-only) | `Identity.svelte` | `real-server/idevid-iak.spec.ts` | covered |
| `IDevIDService.GetDeviceAttributes` | `GET /api/v1/idevid/attributes` | `(dashboard)/devices/idevid/identity/page.tsx` | `Identity.svelte` | `real-server/idevid-identity.spec.ts` | covered |
| `IDevIDService.FlushTransientContexts` | `POST /api/v1/idevid/flush` | `(dashboard)/devices/idevid/identity/page.tsx` | `Identity.svelte` | `real-server/idevid-identity.spec.ts` | covered |
| `IDevIDService.ActivateCredential` | `POST /api/v1/idevid/activate-credential` | `(dashboard)/devices/idevid/identity/page.tsx` | `Identity.svelte` | `real-server/idevid-identity.spec.ts` | covered |

### InvitationService (`invitation.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `InvitationService.CreateInvitation` | `POST /api/v1/invitations` | `(dashboard)/tenant/invitations/page.tsx` | - | `tenant-management.spec.ts` | covered |
| `InvitationService.GetInvitation` | `GET /api/v1/invitations/{id:[0-9]+}` | `(dashboard)/tenant/invitations/page.tsx` | `InvitationDetails.svelte` | `real-server/invitations.spec.ts` | covered |
| `InvitationService.GetInvitationByToken` | `GET /api/v1/invitations/token/{token}` | `auth/webauthn/page.tsx` | `InvitationDetails.svelte` | `real-server/invitation-accept.spec.ts` | covered |
| `InvitationService.ListInvitations` | `GET /api/v1/invitations` | `(dashboard)/tenant/invitations/page.tsx` | - | `tenant-management.spec.ts` | covered |
| `InvitationService.RevokeInvitation` | `POST /api/v1/invitations/{id:[0-9]+}/revoke` | `(dashboard)/tenant/invitations/page.tsx` | - | `tenant-management.spec.ts` | covered |
| `InvitationService.AcceptInvitation` | `POST /api/v1/invitations/accept` | `auth/webauthn/page.tsx` | `InvitationDetails.svelte` | `real-server/invitation-accept.spec.ts` | covered |
| `InvitationService.DeleteInvitation` | `DELETE /api/v1/invitations/{id:[0-9]+}` | `(dashboard)/tenant/invitations/page.tsx` | - | `tenant-management.spec.ts` | covered |

### KeyManagementService (`kms.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `KeyManagementService.GenerateKey` | `POST /api/v1/kms/keys` | `(dashboard)/kms/page.tsx` | - | `kms.spec.ts` | covered |
| `KeyManagementService.ImportKey` | `POST /api/v1/kms/keys/import` | `(dashboard)/kms/[id]/page.tsx`<br>`(dashboard)/kms/page.tsx` (read-only) | - | - | partial |
| `KeyManagementService.GetKey` | `GET /api/v1/kms/keys/{name}` | `(dashboard)/kms/[id]/page.tsx` | - | `kms.spec.ts` | covered |
| `KeyManagementService.ListKeys` | `GET /api/v1/kms/keys` | `(dashboard)/kms/page.tsx` | - | `kms.spec.ts` | covered |
| `KeyManagementService.DeleteKey` | `DELETE /api/v1/kms/keys/{name}` | `(dashboard)/kms/[id]/page.tsx`<br>`(dashboard)/kms/page.tsx` | - | `kms.spec.ts` | covered |
| `KeyManagementService.RotateKey` | `POST /api/v1/kms/keys/{name}/rotate` | `(dashboard)/kms/page.tsx` | - | `kms.spec.ts` | covered |
| `KeyManagementService.UpdateKeyStatus` | `PUT /api/v1/kms/keys/{name}/status` | - | - | - | missing |
| `KeyManagementService.ExportKey` | - | `(dashboard)/kms/page.tsx` | - | `kms.spec.ts` | covered |
| `KeyManagementService.GetKeyVersions` | `GET /api/v1/kms/keys/{name}/versions` | - | - | - | missing |
| `KeyManagementService.Encrypt` | `POST /api/v1/kms/encrypt/{name}` | `(dashboard)/kms/[id]/page.tsx` | - | `kms.spec.ts` | covered |
| `KeyManagementService.Decrypt` | `POST /api/v1/kms/decrypt/{name}` | `(dashboard)/kms/[id]/page.tsx` | - | `kms.spec.ts` | covered |
| `KeyManagementService.BatchEncrypt` | - | - | - | - | missing |
| `KeyManagementService.BatchDecrypt` | - | - | - | - | missing |
| `KeyManagementService.Rewrap` | - | - | - | - | missing |
| `KeyManagementService.Sign` | `POST /api/v1/kms/sign/{name}` | `(dashboard)/kms/[id]/page.tsx` | - | `kms.spec.ts` | covered |
| `KeyManagementService.Verify` | `POST /api/v1/kms/verify/{name}` | `(dashboard)/kms/[id]/page.tsx` | - | `kms.spec.ts` | covered |
| `KeyManagementService.Hash` | `POST /api/v1/kms/hash` | `(dashboard)/kms/encrypt/page.tsx` | - | `real-server/kms-crypto-tools.spec.ts` | covered |
| `KeyManagementService.HMAC` | `POST /api/v1/kms/hmac/{name}` | `(dashboard)/kms/encrypt/page.tsx` | - | `real-server/kms-crypto-tools.spec.ts` | partial: withheld on the page, because the pinned go-quicbaas v0.12.0-alpha keys each MAC with a fresh data key and a MAC never verifies |
| `KeyManagementService.VerifyHMAC` | `POST /api/v1/kms/hmac/{name}/verify` | `(dashboard)/kms/encrypt/page.tsx` | - | `real-server/kms-crypto-tools.spec.ts` | partial: withheld on the page, because the pinned go-quicbaas v0.12.0-alpha keys each MAC with a fresh data key and a MAC never verifies |
| `KeyManagementService.GenerateRandom` | `POST /api/v1/kms/random` | `(dashboard)/kms/encrypt/page.tsx` | - | `real-server/kms-crypto-tools.spec.ts` | covered |
| `KeyManagementService.GenerateDataKey` | `POST /api/v1/kms/data-keys` | `(dashboard)/kms/encrypt/page.tsx` | - | `real-server/kms-crypto-tools.spec.ts` | covered |
| `KeyManagementService.GenerateWrappedDataKey` | `POST /api/v1/kms/data-keys/wrapped` | `(dashboard)/kms/encrypt/page.tsx` | - | `real-server/kms-crypto-tools.spec.ts` | covered |
| `KeyManagementService.BackendStatus` | `GET /api/v1/kms/backend/status` | `(dashboard)/kms/encrypt/page.tsx` | - | `real-server/kms-crypto-tools.spec.ts` | covered |

### LUKSService (`luks.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `LUKSService.Status` | - | - | - | - | not-UI: host-local disk volumes |
| `LUKSService.ListSlots` | - | - | - | - | not-UI: host-local disk volumes |
| `LUKSService.Info` | - | - | - | - | not-UI: host-local disk volumes |
| `LUKSService.EnrollPassphrase` | - | - | - | - | not-UI: host-local disk volumes |
| `LUKSService.EnrollFIDO2` | - | - | - | - | not-UI: host-local disk volumes |
| `LUKSService.EnrollTPM` | - | - | - | - | not-UI: host-local disk volumes |
| `LUKSService.EnrollRecovery` | - | - | - | - | not-UI: host-local disk volumes |
| `LUKSService.RemoveKey` | - | - | - | - | not-UI: host-local disk volumes |
| `LUKSService.TestUnlock` | - | - | - | - | not-UI: host-local disk volumes |
| `LUKSService.ChangePassphrase` | - | - | - | - | not-UI: host-local disk volumes |

### MessagingService (`messaging.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `MessagingService.CreateChannel` | `POST /api/v1/messaging/channels` | - | - | - | blocked: integration |
| `MessagingService.DeleteChannel` | `DELETE /api/v1/messaging/channels/{name}` | - | - | - | blocked: integration |
| `MessagingService.GetChannel` | `GET /api/v1/messaging/channels/{name}` | - | - | - | blocked: integration |
| `MessagingService.ListChannels` | `GET /api/v1/messaging/channels` | - | - | - | blocked: integration |
| `MessagingService.Publish` | `POST /api/v1/messaging/channels/{channel}/messages` | - | - | - | blocked: integration |
| `MessagingService.GetStats` | `GET /api/v1/messaging/stats` | - | - | - | blocked: integration |
| `MessagingService.GetDedupStats` | `GET /api/v1/messaging/dedup-stats` | - | - | - | blocked: integration |
| `MessagingService.GetChannelStats` | `GET /api/v1/messaging/channels/{channel}/stats` | - | - | - | blocked: integration |

### NTPService (`ntp.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `NTPService.GetStatus` | `GET /api/v1/ntp/status` | `(dashboard)/networking/ntp/page.tsx` | - | `web/e2e/real-server/ntp.spec.ts` | covered |
| `NTPService.ListSources` | `GET /api/v1/ntp/sources` | `(dashboard)/networking/ntp/page.tsx` | - | `web/e2e/real-server/ntp.spec.ts` | covered |
| `NTPService.Step` | `POST /api/v1/ntp/step` | `(dashboard)/networking/ntp/page.tsx` | - | `web/e2e/real-server/ntp.spec.ts` | covered |

### ObjectStorageService (`objectstorage.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `ObjectStorageService.PutObject` | `POST /api/v1/object-storage/objects` | - | - | - | blocked: integration |
| `ObjectStorageService.GetObject` | `GET /api/v1/object-storage/object` | - | - | - | blocked: integration |
| `ObjectStorageService.DeleteObject` | `DELETE /api/v1/object-storage/object` | - | - | - | blocked: integration |
| `ObjectStorageService.HeadObject` | `GET /api/v1/object-storage/object/metadata` | - | - | - | blocked: integration |
| `ObjectStorageService.ListObjects` | `GET /api/v1/object-storage/objects` | - | - | - | blocked: integration |
| `ObjectStorageService.CopyObject` | `POST /api/v1/object-storage/objects/copy` | - | - | - | blocked: integration |
| `ObjectStorageService.ListObjectsByTag` | `GET /api/v1/object-storage/objects/by-tag` | - | - | - | blocked: integration |
| `ObjectStorageService.ListTenantObjects` | `GET /api/v1/object-storage/tenants/{tenant_id}/objects` | - | - | - | blocked: integration |

### OverlayService (`overlay.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `OverlayService.ListVTEPs` | `GET /api/v1/overlay/vteps` | `(dashboard)/networking/overlays/vteps/page.tsx` | - | `real-server/overlay-vteps.spec.ts` | covered |
| `OverlayService.GetVTEP` | `GET /api/v1/overlay/vteps/{nodeId}` | `(dashboard)/networking/overlays/vteps/page.tsx` | - | `real-server/overlay-vteps.spec.ts` | covered |
| `OverlayService.CreateVNI` | `POST /api/v1/overlay/vnis` | `(dashboard)/networking/overlays/page.tsx` | - | `real-server/overlay-vnis.spec.ts` | covered |
| `OverlayService.DeleteVNI` | `DELETE /api/v1/overlay/vnis/{vni:[0-9]+}` | `(dashboard)/networking/overlays/vteps/page.tsx` | - | `real-server/overlay-vteps.spec.ts` | covered |
| `OverlayService.ListVNIs` | `GET /api/v1/overlay/vnis` | `(dashboard)/networking/overlays/page.tsx` | - | `real-server/overlay-vnis.spec.ts` | covered |
| `OverlayService.ListTunnels` | `GET /api/v1/overlay/tunnels` | `(dashboard)/networking/overlays/vteps/page.tsx` | - | `real-server/overlay-vteps.spec.ts` | covered |
| `OverlayService.GetTunnelStats` | `GET /api/v1/overlay/tunnels/stats` | `(dashboard)/networking/overlays/vteps/page.tsx` | - | `real-server/overlay-vteps.spec.ts` | covered |
| `OverlayService.ListRemoteMACs` | `GET /api/v1/overlay/macs` | `(dashboard)/networking/overlays/vteps/page.tsx` | - | `real-server/overlay-vteps.spec.ts` | covered |
| `OverlayService.ForgetMAC` | `DELETE /api/v1/overlay/macs` | `(dashboard)/networking/overlays/vteps/page.tsx` | - | `real-server/overlay-vteps.spec.ts` | covered |
| `OverlayService.GetOverlayStatus` | `GET /api/v1/overlay/status` | `(dashboard)/networking/overlays/vteps/page.tsx` | - | `real-server/overlay-vteps.spec.ts` | covered |

### PIVService (`piv.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `PIVService.ListDevices` | - | - | - | - | not-UI: host-local smartcard |
| `PIVService.ListSlots` | - | - | - | - | not-UI: host-local smartcard |
| `PIVService.SlotInfo` | - | - | - | - | not-UI: host-local smartcard |
| `PIVService.Generate` | - | - | - | - | not-UI: host-local smartcard |
| `PIVService.Import` | - | - | - | - | not-UI: host-local smartcard |
| `PIVService.Sign` | - | - | - | - | not-UI: host-local smartcard |
| `PIVService.Attest` | - | - | - | - | not-UI: host-local smartcard |
| `PIVService.Reset` | - | - | - | - | not-UI: host-local smartcard |

### DNSService (`platform_dns.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `DNSService.CreateZone` | `POST /api/v1/dns/zones` | `(dashboard)/networking/dns/page.tsx` | - | `networking.spec.ts` | covered |
| `DNSService.GetZone` | `GET /api/v1/dns/zones/{zone}` | `(dashboard)/networking/dns/[zone]/page.tsx` | - | `real-server/dns.spec.ts` ("DNS zone and record writes") | covered |
| `DNSService.UpdateZone` | `PUT /api/v1/dns/zones/{zone}` | `(dashboard)/networking/dns/[zone]/page.tsx`<br>`(dashboard)/networking/dns/page.tsx` (read-only) | - | - | partial |
| `DNSService.DeleteZone` | `DELETE /api/v1/dns/zones/{zone}` | `(dashboard)/networking/dns/page.tsx` | - | `networking.spec.ts` | covered |
| `DNSService.ListZones` | `GET /api/v1/dns/zones` | `(dashboard)/networking/dns/page.tsx` | - | `networking.spec.ts` | covered |
| `DNSService.AddRecord` | `POST /api/v1/dns/zones/{zone}/records` | `(dashboard)/networking/dns/[zone]/page.tsx` | - | `real-server/dns.spec.ts` ("DNS zone and record writes") | covered |
| `DNSService.DeleteRecord` | `DELETE /api/v1/dns/zones/{zone}/records/{type}/{name}` | `(dashboard)/networking/dns/[zone]/page.tsx` | - | `real-server/dns.spec.ts` ("DNS zone and record writes") | covered |
| `DNSService.UpdateRecord` | `PUT /api/v1/dns/zones/{zone}/records` | `(dashboard)/networking/dns/[zone]/page.tsx` | - | `real-server/dns.spec.ts` ("DNS zone and record writes") | covered |
| `DNSService.ListRecords` | `GET /api/v1/dns/zones/{zone}/records` | `(dashboard)/networking/dns/[zone]/page.tsx` | - | `real-server/dns.spec.ts` | covered |
| `DNSService.SignZone` | `POST /api/v1/dns/zones/{zone}/sign` | `(dashboard)/networking/dns/[zone]/page.tsx` | - | `real-server/dns.spec.ts` | covered |
| `DNSService.GetDNSSECStatus` | `GET /api/v1/dns/zones/{zone}/dnssec` | `(dashboard)/networking/dns/[zone]/page.tsx` | - | `real-server/dns.spec.ts` | covered |
| `DNSService.Resolve` | `GET /api/v1/dns/resolve` | `(dashboard)/networking/dns/page.tsx` | - | `real-server/dns.spec.ts` | covered |
| `DNSService.Register` | `POST /api/v1/dns/register` | `(dashboard)/networking/dns/page.tsx` | - | `real-server/dns.spec.ts` | covered |

### ProvisioningGateway (`provisioning.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `ProvisioningGateway.RegisterPXEDevice` | `POST /api/v1/provisioning/devices/{mac}/register` | - | - | - | not-UI: gatewayd-to-platformd provisioning plumbing |
| `ProvisioningGateway.GetBootConfig` | - | - | - | - | not-UI: gatewayd-to-platformd provisioning plumbing |
| `ProvisioningGateway.ReportDeviceState` | `POST /api/v1/provisioning/devices/{mac}/state` | - | - | - | not-UI: gatewayd-to-platformd provisioning plumbing |
| `ProvisioningGateway.NotifyInstallComplete` | `POST /api/v1/provisioning/devices/{mac}/install-complete` | - | - | - | not-UI: gatewayd-to-platformd provisioning plumbing |

### ProxyService (`proxy.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `ProxyService.CreateRoute` | `POST /api/v1/proxy/routes` | `(dashboard)/networking/proxy/page.tsx` | - | `real-server/proxy-routes.spec.ts` | covered |
| `ProxyService.GetRoute` | `GET /api/v1/proxy/routes/{id}` | `(dashboard)/networking/proxy/page.tsx` | - | `real-server/proxy-routes.spec.ts` | covered |
| `ProxyService.UpdateRoute` | `PUT /api/v1/proxy/routes/{id}` | `(dashboard)/networking/proxy/page.tsx` | - | `real-server/proxy-routes.spec.ts` | covered |
| `ProxyService.DeleteRoute` | `DELETE /api/v1/proxy/routes/{id}` | `(dashboard)/networking/proxy/page.tsx` | - | `real-server/proxy-routes.spec.ts` | covered |
| `ProxyService.ListRoutes` | `GET /api/v1/proxy/routes` | `(dashboard)/networking/proxy/page.tsx` | - | `real-server/proxy-routes.spec.ts` | covered |
| `ProxyService.CreatePool` | `POST /api/v1/proxy/pools` | `(dashboard)/networking/proxy/pools/page.tsx` | - | `real-server/proxy-pools.spec.ts` | covered |
| `ProxyService.GetPool` | `GET /api/v1/proxy/pools/{id}` | `(dashboard)/networking/proxy/pools/page.tsx` | - | `real-server/proxy-pools.spec.ts` | covered |
| `ProxyService.UpdatePool` | `PUT /api/v1/proxy/pools/{id}` | `(dashboard)/networking/proxy/pools/page.tsx` | - | `real-server/proxy-pools.spec.ts` | covered |
| `ProxyService.DeletePool` | `DELETE /api/v1/proxy/pools/{id}` | `(dashboard)/networking/proxy/pools/page.tsx` | - | `real-server/proxy-pools.spec.ts` | covered |
| `ProxyService.ListPools` | `GET /api/v1/proxy/pools` | `(dashboard)/networking/proxy/pools/page.tsx` | - | `real-server/proxy-pools.spec.ts` | covered |
| `ProxyService.GetProxyConfig` | `GET /api/v1/proxy/config` | `(dashboard)/networking/proxy/pools/page.tsx` | - | `real-server/proxy-pools.spec.ts` | covered |
| `ProxyService.GetProxyStatus` | `GET /api/v1/proxy/status` | `(dashboard)/networking/proxy/page.tsx` | - | `real-server/proxy-routes.spec.ts` | covered |
| `ProxyService.ReloadProxyConfig` | `POST /api/v1/proxy/reload` | `(dashboard)/networking/proxy/page.tsx` | - | `real-server/proxy-routes.spec.ts` | covered |
| `ProxyService.GetZoneMatrix` | `GET /api/v1/proxy/zone-matrix` | `(dashboard)/networking/proxy/pools/page.tsx` | - | `real-server/proxy-pools.spec.ts` | covered |

### PXEService (`pxe.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `PXEService.RegisterDevice` | `POST /api/v1/pxe/devices` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section (`networking.spec.ts` only displays devices) |
| `PXEService.GetDevice` | `GET /api/v1/pxe/devices/{id}` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section |
| `PXEService.GetDeviceByMAC` | `GET /api/v1/pxe/devices/mac/{mac}` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section |
| `PXEService.ListDevices` | `GET /api/v1/pxe/devices` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section (`networking.spec.ts` lists devices from a mocked server only) |
| `PXEService.RemoveDevice` | `DELETE /api/v1/pxe/devices/{id}` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section |
| `PXEService.UpdateState` | `PUT /api/v1/pxe/devices/{id}/state` | `(dashboard)/networking/pxe/page.tsx` (device dialog)<br>`(dashboard)/networking/pxe/devices/[mac]/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section (the spec moves state through the SDK, not the set-state control) |
| `PXEService.SetDeviceEnrolled` | `POST /api/v1/pxe/devices/{id}/enrolled` | `(dashboard)/networking/pxe/page.tsx` (device dialog)<br>`(dashboard)/networking/pxe/devices/[mac]/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section |
| `PXEService.Authorize` | `POST /api/v1/pxe/devices/{id}/authorize` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section |
| `PXEService.Quarantine` | `POST /api/v1/pxe/devices/{id}/quarantine` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section |
| `PXEService.Retry` | `POST /api/v1/pxe/devices/{id}/retry` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section |
| `PXEService.GetEvents` | `GET /api/v1/pxe/devices/{id}/events` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section |
| `PXEService.GetStatus` | `GET /api/v1/pxe/status` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section (`networking.spec.ts` shows status from a mocked server only) |
| `PXEService.StartService` | `POST /api/v1/pxe/start` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section |
| `PXEService.StopService` | `POST /api/v1/pxe/stop` | `(dashboard)/networking/pxe/page.tsx` | - | `real-server/pxe.spec.ts` | gated-off: the configuration of the real-server test daemon has no `pxe:` section |
| `PXEService.WebhookComplete` | `POST /api/v1/pxe/webhook/complete` | - | - | - | not-UI: a server-to-server callback (the installer on the booting machine reports completion), not an operator action |

### RegistryService (`registry.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `RegistryService.Push` | `POST /api/v1/compute/images` | - | - | - | not-UI: streaming plumbing |
| `RegistryService.Pull` | - | - | - | - | not-UI: streaming plumbing |
| `RegistryService.List` | `GET /api/v1/compute/images`; tags `GET /v2/{name:.+}/tags/list` | `/compute/registry` | `Registry.svelte` | `real-server/registry-seeded.spec.ts` | covered |
| `RegistryService.Inspect` | `GET /api/v1/compute/images/{repository:.+}` | `/compute/registry` | `Registry.svelte` | `real-server/registry-seeded.spec.ts` | covered |
| `RegistryService.Delete` | `DELETE /v2/{name:.+}/manifests/{reference}` | `/compute/registry` | `Registry.svelte` | `real-server/registry-seeded.spec.ts` | covered |
| `RegistryService.Status` | `GET /api/v1/compute/images/status` | `/compute/registry` | `Registry.svelte` | `real-server/registry-seeded.spec.ts` | covered |

### SchedulerService (`scheduler.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `SchedulerService.CreateJob` | `POST /api/v1/scheduler/jobs` | - | - | - | blocked: integration |
| `SchedulerService.GetJob` | `GET /api/v1/scheduler/jobs/{job_id}` | - | - | - | blocked: integration |
| `SchedulerService.UpdateJob` | `PATCH /api/v1/scheduler/jobs/{job_id}` | - | - | - | blocked: integration |
| `SchedulerService.DeleteJob` | `DELETE /api/v1/scheduler/jobs/{job_id}` | - | - | - | blocked: integration |
| `SchedulerService.ListJobs` | `GET /api/v1/scheduler/jobs` | - | - | - | blocked: integration |
| `SchedulerService.TriggerJob` | `POST /api/v1/scheduler/jobs/{job_id}/trigger` | - | - | - | blocked: integration |
| `SchedulerService.PauseJob` | `POST /api/v1/scheduler/jobs/{job_id}/pause` | - | - | - | blocked: integration |
| `SchedulerService.ResumeJob` | `POST /api/v1/scheduler/jobs/{job_id}/resume` | - | - | - | blocked: integration |
| `SchedulerService.CancelJob` | `POST /api/v1/scheduler/jobs/{job_id}/cancel` | - | - | - | blocked: integration |
| `SchedulerService.GetJobHistory` | `GET /api/v1/scheduler/jobs/{job_id}/history` | - | - | - | blocked: integration |
| `SchedulerService.GetStatus` | `GET /api/v1/scheduler/status` | - | - | - | blocked: integration |

### SDNService (`sdn.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `SDNService.CreateBridge` | `POST /api/v1/sdn/bridges` | `(dashboard)/networking/sdn/page.tsx` | - | `networking.spec.ts` | covered |
| `SDNService.DeleteBridge` | `DELETE /api/v1/sdn/bridges/{name}` | `(dashboard)/networking/sdn/page.tsx` | - | `real-server/sdn-bridges.spec.ts` | covered |
| `SDNService.GetBridge` | `GET /api/v1/sdn/bridges/{name}` | `(dashboard)/networking/sdn/page.tsx` | - | `real-server/sdn-bridges.spec.ts` | covered |
| `SDNService.ListBridges` | `GET /api/v1/sdn/bridges` | `(dashboard)/networking/flows/page.tsx`<br>`(dashboard)/networking/ports/page.tsx`<br>`(dashboard)/networking/sdn/page.tsx` (+1) | - | `networking.spec.ts` | covered |
| `SDNService.AddPort` | `POST /api/v1/sdn/bridges/{name}/ports` | `(dashboard)/networking/ports/page.tsx` | - | `networking.spec.ts` | covered |
| `SDNService.DeletePort` | `DELETE /api/v1/sdn/bridges/{name}/ports/{port}` | `(dashboard)/networking/ports/page.tsx` | - | `networking.spec.ts` | covered |
| `SDNService.GetPort` | `GET /api/v1/sdn/bridges/{name}/ports/{port}/state` | `(dashboard)/networking/ports/page.tsx` | - | `real-server/sdn-port-actions.spec.ts` | covered |
| `SDNService.ListPorts` | `GET /api/v1/sdn/bridges/{name}/ports` | `(dashboard)/networking/ports/page.tsx` | - | `networking.spec.ts` | covered |
| `SDNService.SetPortState` | `PUT /api/v1/sdn/bridges/{name}/ports/{port}/state` | `(dashboard)/networking/ports/page.tsx` | - | `real-server/sdn-port-actions.spec.ts` | covered |
| `SDNService.AddFlow` | `POST /api/v1/sdn/flows` | `(dashboard)/networking/flows/page.tsx` | - | `networking.spec.ts` | covered |
| `SDNService.DeleteFlow` | `DELETE /api/v1/sdn/flows` | `(dashboard)/networking/flows/page.tsx` | - | `networking.spec.ts` | covered |
| `SDNService.ListFlows` | `GET /api/v1/sdn/flows` | `(dashboard)/networking/flows/page.tsx`<br>`(dashboard)/networking/sdn/page.tsx` | - | `networking.spec.ts` | covered |
| `SDNService.FlushFlows` | - | - | - | - | missing |
| `SDNService.CreateVLAN` | `POST /api/v1/sdn/vlans` | `(dashboard)/networking/vlans/page.tsx` | - | `networking.spec.ts` | covered |
| `SDNService.DeleteVLAN` | `DELETE /api/v1/sdn/vlans/{vlan_id}` | `(dashboard)/networking/vlans/page.tsx` | - | `networking.spec.ts` | covered |
| `SDNService.ListVLANs` | `GET /api/v1/sdn/vlans` | `(dashboard)/networking/vlans/page.tsx` | - | `networking.spec.ts` | covered |
| `SDNService.AuthenticatePort` | `POST /api/v1/sdn/bridges/{name}/ports/{port}/auth` | `(dashboard)/networking/ports/page.tsx` | - | `real-server/sdn-port-actions.spec.ts` | covered |
| `SDNService.RevokePortAuth` | `DELETE /api/v1/sdn/bridges/{name}/ports/{port}/auth` | `(dashboard)/networking/ports/page.tsx` | - | `real-server/sdn-port-actions.spec.ts` | covered |
| `SDNService.GetPortStats` | `GET /api/v1/sdn/bridges/{name}/ports/{port}/stats` | `(dashboard)/networking/ports/page.tsx` | - | `real-server/sdn-bridges.spec.ts` | covered |
| `SDNService.GetFlowStats` | - | - | - | - | missing |
| `SDNService.ApplyPolicy` | `POST /api/v1/sdn/policies` | - | - | - | missing |
| `SDNService.CreatePolicy` | `POST /api/v1/sdn/policies/create` | `(dashboard)/networking/policies/page.tsx` | - | `real-server/sdn-policies.spec.ts` | covered |
| `SDNService.GetPolicy` | `GET /api/v1/sdn/policies/{id}` | `(dashboard)/networking/policies/page.tsx` | - | `real-server/sdn-policies.spec.ts` | covered |
| `SDNService.ListPolicies` | `GET /api/v1/sdn/policies` | `(dashboard)/networking/policies/page.tsx` | - | `real-server/sdn-policies.spec.ts` | covered |
| `SDNService.DeletePolicy` | `DELETE /api/v1/sdn/policies/{id}` | `(dashboard)/networking/policies/page.tsx` | - | `real-server/sdn-policies.spec.ts` | covered |
| `SDNService.CreateNetworkZone` | `POST /api/v1/sdn/zones` | `(dashboard)/networking/zones/page.tsx` | - | `real-server/networking-zones.spec.ts` | covered |
| `SDNService.UpdateNetworkZone` | `PUT /api/v1/sdn/zones/{name}` | `(dashboard)/networking/zones/page.tsx` | - | `real-server/networking-zones.spec.ts` | covered |
| `SDNService.DeleteNetworkZone` | `DELETE /api/v1/sdn/zones/{name}` | `(dashboard)/networking/zones/page.tsx` | - | `real-server/networking-zones.spec.ts` | covered |
| `SDNService.ListNetworkZones` | `GET /api/v1/sdn/zones` | `(dashboard)/networking/zones/page.tsx` | - | `real-server/networking-zones.spec.ts` | covered |
| `SDNService.StreamFlowLogs` | - | - | - | - | not-UI: streaming plumbing |
| `SDNService.GetNetworkTopology` | `GET /api/v1/sdn/topology` | - | - | - | missing |

`SDNService.GetNetworkTopology` is `getNetworkTopology` in the TypeScript SDK. The
route needs the scope `sdn:read` and takes `pagination.page`,
`pagination.pageSize`, `pagination.sortBy` and `pagination.ascending`, all optional.
It answers the hosts with their bridges and ports, and the links between them. A
host whose record is more than 90 seconds old is listed as not answering, and a
tenant's caller gets only its own ports, with their bridges and hosts. The fields
are in [the SDN API](../sdn/api.md#network-topology).

### SwitchService (`switch.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `SwitchService.ListPorts` | `GET /api/v1/switches/{switch}/ports` | `(dashboard)/networking/switches/page.tsx` | - | `real-server/switch-harness.spec.ts` | covered |
| `SwitchService.GetPortStatus` | `GET /api/v1/switches/{switch}/ports/{port}` | `(dashboard)/networking/switches/page.tsx` | - | `real-server/switch-harness.spec.ts` | covered |
| `SwitchService.SetPortVLAN` | `POST /api/v1/switches/{switch}/ports/{port}/vlan` | `(dashboard)/networking/switches/page.tsx` | - | `real-server/switch-harness.spec.ts` | covered |
| `SwitchService.EnablePort` | `POST /api/v1/switches/{switch}/ports/{port}/enable` | `(dashboard)/networking/switches/page.tsx` | - | `real-server/switch-harness.spec.ts` | covered |
| `SwitchService.DisablePort` | `POST /api/v1/switches/{switch}/ports/{port}/disable` | `(dashboard)/networking/switches/page.tsx` | - | `real-server/switch-harness.spec.ts` | covered |

### TenantService (`tenant.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `TenantService.ListTenants` | `GET /api/v1/tenants` | - | - | - | missing |
| `TenantService.GetTenant` | `GET /api/v1/tenants/{id}` | `(dashboard)/dashboard/page.tsx`<br>`(dashboard)/tenant/page.tsx` | - | `real-server/auth-port.spec.ts`<br>`real-server/dashboard.spec.ts`<br>`tenant.spec.ts` | covered |
| `TenantService.GetTenantByName` | `GET /api/v1/tenants/by-name/{name}` | - | - | - | missing |
| `TenantService.CreateTenant` | `POST /api/v1/tenants` | `(dashboard)/dashboard/page.tsx`<br>`(dashboard)/tenant/page.tsx` (read-only) | - | - | partial |
| `TenantService.CreateInitialAdminInvitation` | `POST /api/v1/tenants/{id}/initial-admin-invitation` | - | - | - | unmapped |
| `TenantService.UpdateTenant` | `PUT /api/v1/tenants/{id}` | `(dashboard)/dashboard/page.tsx`<br>`(dashboard)/tenant/page.tsx` (read-only) | - | - | partial |
| `TenantService.DeleteTenant` | `DELETE /api/v1/tenants/{id}` | `(dashboard)/dashboard/page.tsx`<br>`(dashboard)/tenant/page.tsx` (read-only) | - | - | partial |
| `TenantService.SuspendTenant` | `POST /api/v1/tenants/{id}/suspend` | - | - | - | missing |
| `TenantService.ResumeTenant` | `POST /api/v1/tenants/{id}/resume` | - | - | - | missing |
| `TenantService.GetQuotas` | `GET /api/v1/tenants/{id}/quotas` | `(dashboard)/tenant/quotas/page.tsx` | - | `tenant-management.spec.ts` | covered |
| `TenantService.UpdateQuotas` | `PUT /api/v1/tenants/{id}/quotas` | `(dashboard)/tenant/quotas/page.tsx` (read-only) | - | - | partial |
| `TenantService.GetUsage` | `GET /api/v1/tenants/{id}/usage` | `(dashboard)/tenant/quotas/page.tsx` | - | `tenant-management.spec.ts` | covered |
| `TenantService.CheckQuota` | `POST /api/v1/tenants/{id}/quota-check` | - | - | - | missing |
| `TenantService.Sync` | `POST /api/v1/tenants/sync` | - | - | - | missing |
| `TenantService.RotateTenantDEK` | `POST /api/v1/tenants/{id}/dek/rotate` | - | - | - | missing |
| `TenantService.GetTenantDEKStatus` | `GET /api/v1/tenants/{id}/dek` | - | - | - | missing |
| `TenantService.InitTenantBarrier` | `POST /api/v1/tenants/{id}/barrier/init` | - | - | - | missing |
| `TenantService.UnsealTenantBarrier` | `POST /api/v1/tenants/{id}/barrier/unseal` | - | - | - | missing |
| `TenantService.SealTenantBarrier` | `POST /api/v1/tenants/{id}/barrier/seal` | - | - | - | missing |
| `TenantService.GetTenantBarrierStatus` | `GET /api/v1/tenants/{id}/barrier` | `(dashboard)/dashboard/page.tsx`<br>`(dashboard)/tenant/page.tsx` | - | `real-server/auth-port.spec.ts`<br>`real-server/dashboard.spec.ts`<br>`tenant.spec.ts` | covered |

The body of `InitTenantBarrier` carries the operator's passphrase in
`passphrase`, base64 of its bytes; a request without one, or with a `threshold`
or `shares` that is not 0, is answered `400`. `UnsealTenantBarrier` takes the
same bytes in `key`, base64 too. In `sdk/javascript`,
`initBarrier(id, { passphrase })` takes the passphrase as typed and encodes it;
`unsealBarrier(id, { key })` takes base64. The SDK's request logger redacts both
bodies.

### TPMService (`tpm.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `TPMService.Info` | `GET /api/v1/tpm/info` | `(dashboard)/tpm/lockout/page.tsx`<br>`(dashboard)/tpm/nvram/page.tsx`<br>`(dashboard)/tpm/status/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `TPMService.Provision` | `POST /api/v1/tpm/provision` | `(dashboard)/tpm/admin/page.tsx` | - | `real-server/tpm-admin.spec.ts` | covered |
| `TPMService.Clear` | `POST /api/v1/tpm/clear` | `(dashboard)/tpm/admin/page.tsx` | - | `real-server/tpm-admin.spec.ts` | covered |
| `TPMService.GetCapabilities` | `GET /api/v1/tpm/capabilities` | `(dashboard)/tpm/admin/page.tsx` | - | `real-server/tpm-admin.spec.ts` | covered |
| `TPMService.GetPlatformAttributes` | `GET /api/v1/tpm/platform` | `(dashboard)/tpm/admin/page.tsx` | - | `real-server/tpm-admin.spec.ts` | covered |
| `TPMService.CreateEK` | `POST /api/v1/tpm/ek` | `(dashboard)/tpm/admin/page.tsx`<br>`(dashboard)/tpm/keys/page.tsx`<br>`(dashboard)/tpm/status/page.tsx` (read-only) | - | `real-server/tpm-admin.spec.ts` (TPM admin EK and SRK writes on the simulator) | covered |
| `TPMService.GetEK` | `GET /api/v1/tpm/ek` | `(dashboard)/tpm/keys/page.tsx`<br>`(dashboard)/tpm/status/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `TPMService.GetEKCertificate` | `GET /api/v1/tpm/ek/certificate` | `(dashboard)/tpm/keys/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `TPMService.ImportEKCertificate` | `POST /api/v1/tpm/ek/certificate` | `(dashboard)/tpm/admin/page.tsx`<br>`(dashboard)/tpm/keys/page.tsx` (read-only) | - | `real-server/tpm-admin.spec.ts` (TPM admin EK and SRK writes on the simulator) | covered |
| `TPMService.DeleteEK` | `DELETE /api/v1/tpm/ek` | `(dashboard)/tpm/admin/page.tsx`<br>`(dashboard)/tpm/keys/page.tsx`<br>`(dashboard)/tpm/status/page.tsx` (read-only) | - | `real-server/tpm-admin.spec.ts` (TPM admin EK and SRK writes on the simulator) | covered |
| `TPMService.CreateSRK` | `POST /api/v1/tpm/srk` | `(dashboard)/tpm/admin/page.tsx`<br>`(dashboard)/tpm/keys/page.tsx`<br>`(dashboard)/tpm/status/page.tsx` (read-only) | - | `real-server/tpm-admin.spec.ts` (TPM admin EK and SRK writes on the simulator) | covered |
| `TPMService.GetSRK` | `GET /api/v1/tpm/srk` | `(dashboard)/tpm/keys/page.tsx`<br>`(dashboard)/tpm/status/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `TPMService.DeleteSRK` | `DELETE /api/v1/tpm/srk` | `(dashboard)/tpm/admin/page.tsx`<br>`(dashboard)/tpm/keys/page.tsx`<br>`(dashboard)/tpm/status/page.tsx` (read-only) | - | `real-server/tpm-admin.spec.ts` (TPM admin EK and SRK writes on the simulator) | covered |
| `TPMService.CreateAK` | `POST /api/v1/tpm/ak` | `(dashboard)/tpm/admin/page.tsx` | - | `real-server/tpm-admin.spec.ts` | covered |
| `TPMService.GetAK` | `GET /api/v1/tpm/ak` | `(dashboard)/tpm/credential/page.tsx` | - | `real-server/tpm-ops.spec.ts` | covered |
| `TPMService.DeleteAK` | `DELETE /api/v1/tpm/ak` | `(dashboard)/tpm/admin/page.tsx` | - | `real-server/tpm-admin.spec.ts` | covered |
| `TPMService.Seal` | `POST /api/v1/tpm/seal` | `(dashboard)/tpm/seal/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `TPMService.Unseal` | `POST /api/v1/tpm/unseal` | `(dashboard)/tpm/seal/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `TPMService.Quote` | `POST /api/v1/tpm/quote` | `(dashboard)/tpm/quote/page.tsx` | - | `real-server/tpm-ops.spec.ts` | covered |
| `TPMService.VerifyQuote` | `POST /api/v1/tpm/quote/verify` | `(dashboard)/tpm/quote/page.tsx` | - | `real-server/tpm-ops.spec.ts` | covered |
| `TPMService.Certify` | `POST /api/v1/tpm/certify` | `(dashboard)/tpm/credential/page.tsx` | - | `real-server/tpm-ops.spec.ts` | covered |
| `TPMService.GetEventLog` | `GET /api/v1/tpm/eventlog` | `(dashboard)/tpm/eventlog/page.tsx` | - | `real-server/tpm-ops.spec.ts` | covered |
| `TPMService.GetPCRs` | `GET /api/v1/tpm/pcrs` | `(dashboard)/tpm/pcrs/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `TPMService.ExtendPCR` | `POST /api/v1/tpm/pcrs/extend` | `(dashboard)/tpm/pcrs/page.tsx` | - | `real-server/tpm-ops.spec.ts` | covered |
| `TPMService.MakeCredential` | `POST /api/v1/tpm/make-credential` | `(dashboard)/tpm/credential/page.tsx` | - | `real-server/tpm-ops.spec.ts` | covered |
| `TPMService.ActivateCredential` | `POST /api/v1/tpm/activate-credential` | `(dashboard)/tpm/credential/page.tsx` | - | `real-server/tpm-ops.spec.ts` | covered |
| `TPMService.DefineNVRAM` | `POST /api/v1/tpm/nvram` | `(dashboard)/tpm/nvram/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `TPMService.WriteNVRAM` | `PUT /api/v1/tpm/nvram/{index}` | `(dashboard)/tpm/nvram/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `TPMService.ReadNVRAM` | `GET /api/v1/tpm/nvram/{index}` | `(dashboard)/tpm/nvram/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `TPMService.UndefineNVRAM` | `DELETE /api/v1/tpm/nvram/{index}` | `(dashboard)/tpm/nvram/page.tsx` | - | `tpm-attestation.spec.ts` | covered |
| `TPMService.GetRandom` | `POST /api/v1/tpm/random` | `(dashboard)/tpm/credential/page.tsx` | - | `real-server/tpm-ops.spec.ts` | covered |

### VPNService (`vpn.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `VPNService.EnrolPeer` | `POST /api/v1/vpn/peers` | `(dashboard)/networking/vpn/page.tsx` | - | `web/e2e/real-server/vpn.spec.ts` | covered |
| `VPNService.ListPeers` | `GET /api/v1/vpn/peers` | `(dashboard)/networking/vpn/page.tsx` | - | `web/e2e/real-server/vpn.spec.ts` | covered |
| `VPNService.RevokePeer` | `DELETE /api/v1/vpn/peers/{device_id}` | `(dashboard)/networking/vpn/page.tsx` | - | `web/e2e/real-server/vpn.spec.ts` | covered |
| `VPNService.GetStatus` | `GET /api/v1/vpn/status` | `(dashboard)/networking/vpn/page.tsx` | - | `web/e2e/real-server/vpn.spec.ts` | covered |
| `VPNService.GetPosturePolicy` | `GET /api/v1/vpn/posture-policies/{name}` | `(dashboard)/networking/vpn/page.tsx` | - | `web/e2e/real-server/vpn.spec.ts` | covered |
| `VPNService.SetPosturePolicy` | `PUT /api/v1/vpn/posture-policies/{name}` | `(dashboard)/networking/vpn/page.tsx` | - | `web/e2e/real-server/vpn.spec.ts` | covered |
| `VPNService.DeletePosturePolicy` | `DELETE /api/v1/vpn/posture-policies/{name}` | `(dashboard)/networking/vpn/page.tsx` | - | `web/e2e/real-server/vpn.spec.ts` | covered |
| `VPNService.ListPosturePolicies` | `GET /api/v1/vpn/posture-policies` | `(dashboard)/networking/vpn/page.tsx` | - | `web/e2e/real-server/vpn.spec.ts` | covered |

### VTPMService (`vtpm.proto`)

| Operation | REST | Web page | platformctl | Playwright spec | Status |
|---|---|---|---|---|---|
| `VTPMService.CreateBundle` | `POST /api/v1/vtpm/bundles` | `(dashboard)/devices/vtpm/page.tsx` | - | `real-server/device-vtpm-port.spec.ts` | covered |
| `VTPMService.GetBundle` | `GET /api/v1/vtpm/bundles/{id}` | `(dashboard)/devices/vtpm/[id]/page.tsx` | - | `real-server/vtpm-bundle-detail.spec.ts` | covered |
| `VTPMService.DeleteBundle` | `DELETE /api/v1/vtpm/bundles/{id}` | `(dashboard)/devices/vtpm/[id]/page.tsx`<br>`(dashboard)/devices/vtpm/page.tsx` | - | `real-server/device-vtpm-port.spec.ts` | covered |
| `VTPMService.ListBundles` | `GET /api/v1/vtpm/bundles` | `(dashboard)/devices/vtpm/page.tsx` | - | `real-server/device-vtpm-port.spec.ts` | covered |
| `VTPMService.CreateTemplate` | `POST /api/v1/vtpm/templates` | `(dashboard)/devices/vtpm/templates/page.tsx` | - | `real-server/vtpm-templates.spec.ts` | covered |
| `VTPMService.GetTemplate` | `GET /api/v1/vtpm/templates/{id}` | `(dashboard)/devices/vtpm/templates/page.tsx` | - | `real-server/vtpm-templates.spec.ts` | covered |
| `VTPMService.DeleteTemplate` | `DELETE /api/v1/vtpm/templates/{id}` | `(dashboard)/devices/vtpm/templates/page.tsx` | - | `real-server/vtpm-templates.spec.ts` | covered |
| `VTPMService.ListTemplates` | `GET /api/v1/vtpm/templates` | `(dashboard)/devices/vtpm/templates/page.tsx` | - | `real-server/vtpm-templates.spec.ts` | covered |
| `VTPMService.CloneTemplate` | `POST /api/v1/vtpm/templates/{id}/clone` | `(dashboard)/devices/vtpm/templates/page.tsx` | - | `real-server/vtpm-templates.spec.ts` | covered |
| `VTPMService.ExportBundle` | `GET /api/v1/vtpm/bundles/{id}/export` | - | - | - | not-UI: streaming plumbing |
| `VTPMService.ImportBundle` | `POST /api/v1/vtpm/bundles/import` | `(dashboard)/devices/vtpm/page.tsx` | - | `real-server/vtpm-bundle-import.spec.ts` | covered |
| `VTPMService.ValidateBundle` | `POST /api/v1/vtpm/bundles/{id}/validate` | `(dashboard)/devices/vtpm/[id]/page.tsx` | - | `real-server/vtpm-bundle-detail.spec.ts` | covered |
| `VTPMService.GetBundlePath` | `GET /api/v1/vtpm/bundles/{id}/path` | `(dashboard)/devices/vtpm/[id]/page.tsx` | - | `real-server/vtpm-bundle-detail.spec.ts` | covered |
| `VTPMService.GetTPMSocketPath` | `GET /api/v1/vtpm/bundles/{id}/tpm-socket` | `(dashboard)/devices/vtpm/[id]/page.tsx` | - | `real-server/vtpm-bundle-detail.spec.ts` | covered |
| `VTPMService.GetNVRAMPath` | `GET /api/v1/vtpm/bundles/{id}/nvram` | `(dashboard)/devices/vtpm/[id]/page.tsx` | - | `real-server/vtpm-bundle-detail.spec.ts` | covered |
| `VTPMService.StartVTPM` | `POST /api/v1/vtpm/bundles/{id}/start` | `(dashboard)/tpm/vtpm/[id]/page.tsx` | - | `real-server/vtpm-runtime.spec.ts` (capability gate; runtime flow when the runner has swtpm)<br>`vtpm-runtime.spec.ts` (api-mock: runtime flow and pending-operation cases until the E2E runner has swtpm) | partial: the Web Console E2E runner has no swtpm, so the flow test records createBundle's refusal there |
| `VTPMService.StopVTPM` | `POST /api/v1/vtpm/bundles/{id}/stop` | `(dashboard)/tpm/vtpm/[id]/page.tsx` | - | `real-server/vtpm-runtime.spec.ts` (capability gate; runtime flow when the runner has swtpm)<br>`vtpm-runtime.spec.ts` (api-mock: runtime flow and pending-operation cases until the E2E runner has swtpm) | partial: the Web Console E2E runner has no swtpm, so the flow test records createBundle's refusal there |
| `VTPMService.IsVTPMRunning` | `GET /api/v1/vtpm/bundles/{id}/state` | `(dashboard)/tpm/vtpm/[id]/page.tsx` | - | `real-server/vtpm-runtime.spec.ts` (capability gate; runtime flow when the runner has swtpm)<br>`vtpm-runtime.spec.ts` (api-mock: runtime flow and pending-operation cases until the E2E runner has swtpm) | partial: the Web Console E2E runner has no swtpm, so the flow test records createBundle's refusal there |
| `VTPMService.QuoteVTPM` | `POST /api/v1/vtpm/bundles/{id}/quote` | `(dashboard)/tpm/vtpm/[id]/page.tsx` | - | `real-server/vtpm-runtime.spec.ts` (capability gate; runtime flow when the runner has swtpm)<br>`vtpm-runtime.spec.ts` (api-mock: runtime flow and pending-operation cases until the E2E runner has swtpm) | partial: the Web Console E2E runner has no swtpm, so the flow test records createBundle's refusal there |
| `VTPMService.SealVTPM` | `POST /api/v1/vtpm/bundles/{id}/seal` | `(dashboard)/tpm/vtpm/[id]/page.tsx` | - | `real-server/vtpm-runtime.spec.ts` (capability gate; runtime flow when the runner has swtpm)<br>`vtpm-runtime.spec.ts` (api-mock: runtime flow and pending-operation cases until the E2E runner has swtpm) | partial: the Web Console E2E runner has no swtpm, so the flow test records createBundle's refusal there |
| `VTPMService.UnsealVTPM` | `POST /api/v1/vtpm/bundles/{id}/unseal` | `(dashboard)/tpm/vtpm/[id]/page.tsx` | - | `real-server/vtpm-runtime.spec.ts` (capability gate; runtime flow when the runner has swtpm)<br>`vtpm-runtime.spec.ts` (api-mock: runtime flow and pending-operation cases until the E2E runner has swtpm) | partial: the Web Console E2E runner has no swtpm, so the flow test records createBundle's refusal there |
| `VTPMService.ExtendVTPMPCR` | `POST /api/v1/vtpm/bundles/{id}/pcrs/extend` | `(dashboard)/tpm/vtpm/[id]/page.tsx` | - | `real-server/vtpm-runtime.spec.ts` (capability gate; runtime flow when the runner has swtpm)<br>`vtpm-runtime.spec.ts` (api-mock: runtime flow and pending-operation cases until the E2E runner has swtpm) | partial: the Web Console E2E runner has no swtpm, so the flow test records createBundle's refusal there |
| `VTPMService.ReadVTPMPCR` | `GET /api/v1/vtpm/bundles/{id}/pcrs` | `(dashboard)/tpm/vtpm/[id]/page.tsx` | - | `real-server/vtpm-runtime.spec.ts` (capability gate; runtime flow when the runner has swtpm)<br>`vtpm-runtime.spec.ts` (api-mock: runtime flow and pending-operation cases until the E2E runner has swtpm) | partial: the Web Console E2E runner has no swtpm, so the flow test records createBundle's refusal there |

### Status summary by area

| Area (service) | Operations | covered | partial | missing | not-UI | blocked: integration | unmapped |
|---|---|---|---|---|---|---|---|
| AttestationService | 16 | 15 | 0 | 0 | 1 | 0 | 0 |
| BarrierService | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| BMCService | 26 | 25 | 0 | 1 | 0 | 0 | 0 |
| CAService | 13 | 7 | 0 | 6 | 0 | 0 | 0 |
| CacheService | 4 | 0 | 0 | 0 | 0 | 4 | 0 |
| CeremonyService | 7 | 0 | 0 | 7 | 0 | 0 | 0 |
| ClusterService | 5 | 0 | 0 | 5 | 0 | 0 | 0 |
| ComputeService | 39 | 28 | 4 | 2 | 5 | 0 | 0 |
| ConfigDeliveryService | 7 | 3 | 0 | 0 | 4 | 0 | 0 |
| PlatformDaemon | 16 | 12 | 0 | 0 | 4 | 0 | 0 |
| DeviceService | 33 | 29 | 0 | 1 | 2 | 0 | 1 |
| EABService | 11 | 0 | 11 | 0 | 0 | 0 | 0 |
| FIDO2Service | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| GatewayService | 29 | 7 | 6 | 16 | 0 | 0 | 0 |
| PlatformIAMService | 41 | 25 | 3 | 5 | 0 | 8 | 0 |
| IDevIDService | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| InvitationService | 7 | 7 | 0 | 0 | 0 | 0 | 0 |
| KeyManagementService | 23 | 15 | 3 | 5 | 0 | 0 | 0 |
| LUKSService | 10 | 0 | 0 | 0 | 10 | 0 | 0 |
| MessagingService | 8 | 0 | 0 | 0 | 0 | 8 | 0 |
| NTPService | 3 | 3 | 0 | 0 | 0 | 0 | 0 |
| ObjectStorageService | 8 | 0 | 0 | 0 | 0 | 8 | 0 |
| OverlayService | 10 | 10 | 0 | 0 | 0 | 0 | 0 |
| PIVService | 8 | 0 | 0 | 0 | 8 | 0 | 0 |
| DNSService | 13 | 12 | 1 | 0 | 0 | 0 | 0 |
| ProvisioningGateway | 4 | 0 | 0 | 0 | 4 | 0 | 0 |
| ProxyService | 14 | 14 | 0 | 0 | 0 | 0 | 0 |
| PXEService | 15 | 0 | 14 | 0 | 1 | 0 | 0 |
| RegistryService | 6 | 4 | 0 | 0 | 2 | 0 | 0 |
| SchedulerService | 11 | 0 | 0 | 0 | 0 | 11 | 0 |
| SDNService | 31 | 26 | 0 | 4 | 1 | 0 | 0 |
| SwitchService | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| TenantService | 20 | 4 | 4 | 11 | 0 | 0 | 1 |
| TPMService | 31 | 31 | 0 | 0 | 0 | 0 | 0 |
| VPNService | 8 | 8 | 0 | 0 | 0 | 0 | 0 |
| VTPMService | 23 | 14 | 8 | 0 | 1 | 0 | 0 |
| **Total** | **534** | **324** | **54** | **62** | **53** | **39** | **2** |

### Proposed slices

Each item groups the operations of one area. The list gives the operations that
the tables above mark `missing` (they need a page and a spec) or `partial` (they
need a spec, or the write added to a read-only page). An area split over two items
lists them all under its first item.

1. **AttestationService: Manifest, AttestationQuote, HostAttestation, VMAttestation, ContainerAttestation, DeviceVerdicts**: none open.
2. **BMCService (1/2): On, Off, Reset, Cycle, Status, BootDevice…**: 1 missing: DiscoverMACs.
3. **BMCService (2/2): ReplaceWebCertificate, BMC, FactoryCert, User**: see item 2.
4. **CAService: CAInfo, CA, CACertificate, CSR, Certificate**: 6 missing: GetCAInfo, InitCA, InstallCACertificates, UninstallCACertificates, SignCSR, VerifyCertificate.
5. **CeremonyService: Init, Status, Cert, Share, CSR**: 7 missing: Init, Status, ClaimCertBegin, ClaimCertComplete, ClaimShareBegin, ClaimShareComplete, SignCSR.
6. **ClusterService: Bootstrap, Join, Leave, Status, Node**: 5 missing: Bootstrap, Join, Leave, GetStatus, ListNodes.
7. **ComputeService (1/2): VM, VMMetric, Disk, Snapshot, Migration**: 2 missing: ReadVMLogs, ReadContainerLogs; 4 partial: GetContainer, ExecContainer, GetContainerMetrics, AttestContainer.
8. **ComputeService (2/2): Container, ContainerMetric, VMAttestation**: see item 7.
9. **ConfigDeliveryService: FulfillSession, Session**: none open.
10. **PlatformDaemon: Status, Liveness, Readiness, Shutdown, Version, Config…**: none open.
11. **DeviceService (1/2): Device, DeviceBySerial, Profile, ProfileByMACAddress, ProfileBySerial, MatchingProfile…**: 1 missing: GetProfile.
12. **DeviceService (2/2): Template, ProfileFromTemplate, ConfigForDevice, ProfileToDevice, ProfileFromDevice**: see item 11.
13. **EABService: Credential, CredentialByKeyID, CredentialQRCode, EnrollmentURL, CredentialUsed, ExpiredCredential**: 11 partial: CreateCredential, GetCredential, GetCredentialByKeyID, ListCredentials, RevokeCredential, ValidateCredential, DeleteCredential, GetCredentialQRCode, GetEnrollmentURL, MarkCredentialUsed, CleanupExpiredCredentials.
14. **GatewayService (1/2): GatewayMode, GatewaySnapshot, GatewayAdmittedVTEP, BGPPeer, Prefix, IPAMPool…**: 16 missing: SetGatewayMode, GetGatewaySnapshot, ListGatewaySnapshots, GetGatewayAdmittedVTEP, ListGatewayAdmittedVTEPs, GetIPAMPool, AddVIP, RemoveVIP, GetVIP, ListVIPs, SetVIPBackends, GetLBStatus, GetNAT64Status, GetPerfFlows, GetPerfDatapath, GetPerfConntrack; 6 partial: ListBGPPeers, AnnouncePrefix, WithdrawPrefix, CreateIPAMPool, UpdateIPAMPool, DeleteIPAMPool.
15. **GatewayService (2/2): VIP, VIPBackend, LBStatus, NAT64Status, PerfFlow, PerfDatapath…**: see item 14.
16. **PlatformIAMService (1/2): Group, GroupMember, Permission, Token, Tenant**: 5 missing: CreateToken, RevokeToken, VerifyToken, GetTenant, UpdateTenant; 3 partial: CreateGroup, GetGroup, UpdateGroup.
17. **PlatformIAMService (2/2): Policy, App**: see item 16.
18. **IDevIDService: IDevID, IAK, IAKCSR, LDevID, IDevIDCertificate, IAKCertificate…**: none open.
19. **InvitationService: Invitation, InvitationByToken, AcceptInvitation**: none open.
20. **KeyManagementService: Key, KeyStatus, KeyVersion, Encrypt, Decrypt, Rewrap…**: 5 missing: UpdateKeyStatus, GetKeyVersions, BatchEncrypt, BatchDecrypt, Rewrap; 3 partial: ImportKey, HMAC, VerifyHMAC.
21. **NTPService: Status, Source, Step**: none open.
22. **OverlayService: VTEP, VNI, Tunnel, TunnelStat, RemoteMAC, MAC…**: none open.
23. **DNSService: Zone, Record, DNSSECStatus, Resolve, Register**: 1 partial: UpdateZone.
24. **ProxyService: Route, Pool, ProxyConfig, ProxyStatus, ZoneMatrix**: none open.
25. **PXEService: Device, BootConfig, Status**: 14 partial: RegisterDevice, GetDevice, GetDeviceByMAC, ListDevices, RemoveDevice, UpdateState, SetDeviceEnrolled, Authorize, Quarantine, Retry, GetEvents, GetStatus, StartService, StopService.
26. **RegistryService: List, Inspect, Delete, Status**: none open.
27. **SDNService (1/2): Bridge, Port, PortState, Flow, PortAuth, PortStat…**: 4 missing: FlushFlows, GetFlowStats, ApplyPolicy, GetNetworkTopology.
28. **SDNService (2/2): NetworkZone**: see item 27.
29. **SwitchService: Port, PortStatus, PortVLAN**: none open.
30. **TenantService: Tenant, TenantByName, Quota, Sync, TenantDEK, TenantDEKStatus…**: 11 missing: ListTenants, GetTenantByName, SuspendTenant, ResumeTenant, CheckQuota, Sync, RotateTenantDEK, GetTenantDEKStatus, InitTenantBarrier, UnsealTenantBarrier, SealTenantBarrier; 4 partial: CreateTenant, UpdateTenant, DeleteTenant, UpdateQuotas.
31. **TPMService (1/2): Provision, Clear, Capability, PlatformAttribute, EK, EKCertificate…**: none open.
32. **TPMService (2/2): EventLog, PCR, Credential, Random**: see item 31.
33. **VPNService: Peer, Status, PosturePolicy**: none open.
34. **VTPMService (1/2): Bundle, Template, BundlePath, TPMSocketPath, NVRAMPath**: 8 partial: StartVTPM, StopVTPM, IsVTPMRunning, QuoteVTPM, SealVTPM, UnsealVTPM, ExtendVTPMPCR, ReadVTPMPCR.
35. **VTPMService (2/2): VTPM, VTPMRunning, VTPMPCR**: see item 34.

### Method and limits

- Operations: every `rpc` line of `pkg/api/grpc/proto/*.proto`, keyed by its
  enclosing `service`. The row count equals the `rpc` count.
- REST: a route is matched to the operation its handler serves. Two operations
  share one route when the request selects between them, for example the four
  power verbs of `BMCService`.
- Web: a page performs an operation when it, or a module it imports, calls the
  SDK method for that operation.
- `EABService` rows list the platformctl `EABCredentials.svelte` view, which
  performs all eleven operations through the desktop `EABBinding`.
- `IDevIDService`: `DeleteIAK` names no platformctl view.
- Specs: a spec covers a page when it calls `page.goto` on the route of the page.
  A spec that only mocks an API route is not counted. A bare spec name is under
  `web/e2e/`, a `real-server/` name under `web/e2e/real-server/`.
- `not-UI` services: `ProvisioningGateway` (gatewayd to platformd), the
  device-side calls of `ConfigDeliveryService` (`GetNonce`, `FetchConfig`,
  `SignDigest`, `PollSession`), `BarrierService` (root unseal on the local
  socket), `FIDO2Service`, `PIVService` and `LUKSService` (host-local hardware
  and volumes), and streams without a page.
- The `/storage/*` pages call the placeholder routes of `quicbaasStubRoutes`;
  their operations are `blocked: integration` and the pages are not listed
  against them.

---

## Console calls checked against the server

The web console lives in the trusted-platform-console repository. This section lists the REST paths and SDK methods the console calls and
says whether this repository's daemon serves each one.
[Console coverage of the backend operations](#console-coverage-of-the-backend-operations) goes the other way: it maps every gRPC
operation to a page.

An area is mounted only when its backend server exists. Each area was checked
against `configs/platform/templates/single-node/default.yaml`; a row whose
backend is off in that file is marked `not-configured`.

### How to read this file

- **Caller**: the console file, relative to `web/src` in the console repository.
  `(d)` stands for `app/(dashboard)`. These files are not in this repository.
- **SDK**: the service file, `sdk/javascript/src/services/<area>-service.ts`.
  The SDK base URL is `/api` plus the base path of the service, for example
  `/v1/ca`.
- **Route**: the method and path the call sends. In table A the `/api/v1` prefix
  is left out.
- **Server**: `served` means the route is listed in
  `pkg/webservice/v1/testdata/routes.golden`, the routes the v1 router registers
  when every backend is wired (`TestRegisterRoutes_EveryRouteStillExists`). `-`
  means no route matches the method and path, so the call gets a 404 or 405.
- **Status**: `implemented`; `unimplemented` (no route); `stubbed` (the handler
  returns fixed data or echoes the request); `not-configured` (the backend is
  off in the default configuration).

### A. SDK service methods

| Method | Callers | SDK | Route | Server | Status |
|---|---|---|---|---|---|
| attestation.getManifest | (d)/attestation/[id]/attestation-detail-client.tsx | attestation | GET /api/v1/attestation/manifests/{id} | served | implemented |
| attestation.listManifests | (d)/attestation/page.tsx, eventlogs, manifests, quotes, verify | attestation | GET /attestation/manifests | served | implemented |
| attestation.buildManifest | (d)/attestation/page.tsx | attestation | POST /attestation/manifests/build | served | implemented |
| attestation.listDeviceReports | (d)/attestation/page.tsx, (d)/devices/page.tsx | attestation | GET /attestation/reports | served | implemented |
| attestation.getDeviceReport | components/features/attestation/device-report-card.tsx | attestation | GET /attestation/reports/{device_id} | served | implemented |
| attestation.refreshDeviceReport | device-report-card.tsx, components/features/devices/device-table.tsx | attestation | POST /attestation/reports/{id}/refresh | served | implemented |
| ca.listCertificates | (d)/ca/certificates/page.tsx, (d)/dashboard/page.tsx | ca | GET /ca/certificates | served | implemented |
| ca.getCertificate | (d)/ca/certificates/[id]/cert-detail-client.tsx | ca | GET /ca/certificates/{serial} | served | implemented |
| ca.issueCertificate | (d)/ca/certificates/page.tsx | ca | POST /ca/certificates | served | implemented |
| ca.revokeCertificate | certificates/page.tsx, cert-detail-client.tsx | ca | DELETE /ca/certificates/{serial} | served | implemented |
| ca.renewCertificate | certificates/page.tsx | ca | POST /ca/certificates/{serial}/renew | served | implemented |
| ca.downloadCertificatePEM | certificates/page.tsx | ca | GET /ca/certificates/{serial}/download | - | **unimplemented** |
| ca.getCRL | (d)/ca/crl/page.tsx | ca | GET /ca/crl | served | implemented |
| ca.getBundle | (d)/ca/bundle/page.tsx | ca | GET /ca/bundle | served | implemented |
| compute.listVMs | (d)/compute/vms/page.tsx, snapshots | compute | GET /compute/vms | served | implemented |
| compute.getVM | (d)/compute/vms/[id]/vm-detail-client.tsx | compute | GET /compute/vms/{id} | served | implemented |
| compute.createVM | components/features/compute/vm-form.tsx | compute | POST /compute/vms | served | implemented |
| compute.startVM | vm-detail-client.tsx, vm-table.tsx | compute | POST /compute/vms/{id}/start | served | implemented |
| compute.stopVM | vm-detail-client.tsx, vm-table.tsx | compute | POST /compute/vms/{id}/stop | served | implemented |
| compute.rebootVM | vm-detail-client.tsx, vm-table.tsx | compute | POST /compute/vms/{id}/reboot | served | implemented |
| compute.deleteVM | vm-detail-client.tsx, vm-table.tsx | compute | DELETE /compute/vms/{id} | served | implemented |
| compute.listSnapshots | (d)/compute/snapshots/page.tsx | compute | GET /compute/vms/{id}/snapshots | served | implemented |
| compute.deleteSnapshot | snapshots/page.tsx | compute | DELETE /compute/vms/{id}/snapshots/{sid} | served | implemented |
| compute.restoreSnapshot | snapshots/page.tsx | compute | POST /compute/vms/{id}/snapshots/{sid}/restore | served | implemented |
| compute.listContainers | (d)/compute/containers/page.tsx | compute | GET /compute/containers | served | implemented |
| compute.createContainer | components/features/compute/container-form.tsx | compute | POST /compute/containers | served | implemented |
| compute.startContainer | container-table.tsx | compute | POST /compute/containers/{id}/start | served | implemented |
| compute.stopContainer | container-table.tsx | compute | POST /compute/containers/{id}/stop | served | implemented |
| compute.deleteContainer | container-table.tsx | compute | DELETE /compute/containers/{id} | served | implemented |
| device.listDevices | (d)/devices/page.tsx, dashboard, features/devices/idevid-form.tsx | device | GET /devices | served | implemented |
| device.getDevice | (d)/devices/[id]/device-detail-client.tsx | device | GET /devices/{id} | served | implemented |
| device.createDevice | features/devices/device-form.tsx | device | POST /devices | served | implemented |
| device.deleteDevice | device-detail-client.tsx, device-table.tsx | device | DELETE /devices/{id} | served | implemented |
| device.enableDevice | hooks/use-device-toggle.ts | device | POST /devices/{id}/enable | served | implemented |
| device.disableDevice | hooks/use-device-toggle.ts | device | POST /devices/{id}/disable | served | implemented |
| device.recordAttestCert | features/attestation/attest-cert-card.tsx | device | POST /devices/{id}/attest-cert/record | served | implemented |
| device.listProfiles | (d)/devices/profiles/page.tsx | device | GET /device/profiles | served | implemented |
| device.createProfile | profiles/page.tsx, (d)/provisioning/sessions/[sessionId]/session-detail-client.tsx | device | POST /device/profiles | served | implemented |
| device.deleteProfile | profiles/page.tsx | device | DELETE /device/profiles/{id} | served | implemented |
| device.getTemplate | (d)/devices/templates/[id]/template-detail-client.tsx, create-profile-client.tsx | device | GET /device/templates/{id} | served | implemented |
| device.updateTemplate | (d)/devices/templates/[id]/edit/edit-template-client.tsx | device | PUT /device/templates/{id} | served | implemented |
| device.findConfigForDevice | components/features/devices/device-config-lookup.tsx | device | GET /device/profiles/find-config | served | implemented |
| device.assignProfileToDevice | components/features/devices/device-profile-assign-dialog.tsx | device | POST /device/profiles/{id}/assign | served | implemented |
| device.unassignProfileFromDevice | (d)/devices/profiles/page.tsx | device | POST /device/profiles/{id}/unassign | served | implemented |
| device.deleteTemplate | template-detail-client.tsx | device | DELETE /device/templates/{id} | served | implemented |
| device.createProfileFromTemplate | create-profile-client.tsx, session-detail-client.tsx | device | POST /device/templates/{id}/create-profile | served | implemented |
| device.getProvisioningSession | session-detail-client.tsx | device | GET /provisioning/sessions/{id} | served | implemented |
| device.fulfillProvisioningSession | session-detail-client.tsx | device | POST /provisioning/sessions/{id}/fulfill (absolute `/v1/provisioning/...`) | served | implemented |
| dns.listZones | (d)/networking/dns/page.tsx | dns | GET /dns/zones | served | implemented |
| dns.createZone | dns/page.tsx | dns | POST /dns/zones | served | implemented |
| dns.getZone | (d)/networking/dns/[zone]/dns-zone-detail-client.tsx | dns | GET /dns/zones/{zone} | served | implemented |
| dns.deleteZone | features/networking/dns-zone-table.tsx | dns | DELETE /dns/zones/{zone} | served | implemented |
| dns.addRecord | features/networking/dns-record-form.tsx | dns | POST /dns/zones/{zone}/records | served | implemented |
| dns.updateRecord | dns-record-form.tsx | dns | PUT /dns/zones/{zone}/records | served | implemented |
| dns.deleteRecord | dns-record-table.tsx | dns | DELETE /dns/zones/{zone}/records/{type}/{name} | served | implemented |
| gateway.getStatus | (d)/networking/gateway/page.tsx | gateway | GET /gateway/status | served | implemented |
| gateway.getBGPStatus | gateway/page.tsx | gateway | GET /gateway/bgp/status | served | implemented |
| gateway.listAnnouncedPrefixes | gateway/page.tsx | gateway | GET /gateway/bgp/prefixes | served | implemented |
| gateway.listIPAMPools | gateway/page.tsx | gateway | GET /gateway/ipam/pools | served | implemented |
| iam.listUsers | (d)/iam/users/page.tsx, dashboard, (d)/tenant/members/page.tsx, (d)/tenant/page.tsx | iam | GET /iam/tenants/{t}/users | served | implemented |
| iam.getUser | (d)/iam/users/[id]/user-detail-client.tsx | iam | GET /iam/tenants/{t}/users/{id} | served | implemented |
| iam.createUser | users/page.tsx | iam | POST /iam/tenants/{t}/users | served | implemented |
| iam.updateUser | users/page.tsx, user-detail-client.tsx | iam | PUT /iam/tenants/{t}/users/{id} | served | implemented |
| iam.deleteUser | users/page.tsx, tenant/members/page.tsx | iam | DELETE /iam/tenants/{t}/users/{id} | served | implemented |
| iam.assignRole | tenant/members/page.tsx | iam | POST /iam/tenants/{t}/users/{id}/roles (role in body) | - (server: `.../roles/{role}`) | **unimplemented** |
| iam.revokeRole | user-detail-client.tsx | iam | DELETE /iam/tenants/{t}/users/{id}/roles/{role} | served | implemented |
| iam.listRoles | (d)/iam/roles/page.tsx, permissions, users/page.tsx, user-detail-client.tsx | iam | GET /iam/tenants/{t}/roles | served | implemented |
| iam.getRole | (d)/iam/roles/[id]/role-detail-client.tsx | iam | GET /iam/tenants/{t}/roles/{id} | served | implemented |
| iam.createRole | (d)/iam/roles/new/page.tsx | iam | POST /iam/tenants/{t}/roles | served | implemented |
| iam.updateRole | role-detail-client.tsx | iam | PUT /iam/tenants/{t}/roles/{id} | served | implemented |
| iam.deleteRole | roles/page.tsx | iam | DELETE /iam/tenants/{t}/roles/{id} | served | implemented |
| iam.listGroups | (d)/iam/groups/page.tsx, permissions | iam | GET /iam/tenants/{t}/groups | served | implemented |
| iam.getGroup | (d)/iam/groups/[id]/group-detail-client.tsx | iam | GET /iam/tenants/{t}/groups/{id} | served | implemented |
| iam.createGroup | (d)/iam/groups/new/page.tsx | iam | POST /iam/tenants/{t}/groups | served | implemented |
| iam.deleteGroup | groups/page.tsx, group-detail-client.tsx | iam | DELETE /iam/tenants/{t}/groups/{id} | served | implemented |
| iam.listPolicies | (d)/iam/policies/page.tsx, permissions | iam | GET /iam/tenants/{t}/policies | served | implemented |
| iam.getPolicy | (d)/iam/policies/[name]/policy-detail-client.tsx | iam | GET /iam/tenants/{t}/policies/{id} | served | implemented |
| iam.createPolicy | (d)/iam/policies/new/page.tsx | iam | POST /iam/tenants/{t}/policies | served | implemented |
| iam.deletePolicy | policies/page.tsx, policy-detail-client.tsx | iam | DELETE /iam/tenants/{t}/policies/{id} | served | implemented |
| iam.listApps | (d)/iam/apps/page.tsx, (d)/iam/tokens/page.tsx | iam | GET /iam/tenants/{t}/apps | served | implemented |
| iam.getApp | (d)/iam/apps/[clientId]/app-detail-client.tsx | iam | GET /iam/tenants/{t}/apps/{id} | served | implemented |
| iam.registerApp | (d)/iam/apps/new/page.tsx, tokens/page.tsx | iam | POST /iam/tenants/{t}/apps | served | implemented |
| iam.deleteApp | apps/page.tsx, app-detail-client.tsx, tokens/page.tsx | iam | DELETE /iam/tenants/{t}/apps/{id} | served | implemented |
| iam.rotateAppSecret | tokens/page.tsx | iam | POST /iam/tenants/{t}/apps/{id}/rotate | served | implemented |
| idevid.getIDevIDInfo | (d)/devices/idevid/[id]/idevid-detail-client.tsx, (d)/tpm/keys/page.tsx, (d)/tpm/status/page.tsx | idevid | GET /idevid/info | served | implemented |
| idevid.generateIDevID | idevid-detail-client.tsx, features/devices/idevid-form.tsx, idevid-table.tsx | idevid | POST /idevid/generate | served | implemented |
| idevid.deleteIDevID | idevid-detail-client.tsx, idevid-table.tsx | idevid | DELETE /idevid | served | implemented |
| idevid.createIDevIDCSR | idevid-form.tsx | idevid | POST /idevid/csr | served | implemented |
| idevid.getIDevIDCertificate | idevid-detail-client.tsx, idevid-table.tsx, tpm/keys/page.tsx | idevid | GET /idevid/certificate | served | implemented |
| idevid.deleteIDevIDCertificate | idevid-detail-client.tsx, idevid-table.tsx | idevid | DELETE /idevid/certificate | served | implemented |
| idevid.getIAKInfo | tpm/keys/page.tsx, tpm/status/page.tsx | idevid | GET /idevid/iak | served | implemented |
| idevid.getIAKCertificate | tpm/keys/page.tsx | idevid | GET /idevid/iak/certificate | served | implemented |
| kms.listKeys | (d)/kms/page.tsx | kms | GET /kms/keys | served | implemented |
| kms.getKey | (d)/kms/[id]/key-detail-client.tsx | kms | GET /kms/keys/{name}[?version=] | served | implemented |
| kms.generateKey | kms/page.tsx | kms | POST /kms/keys | served | implemented |
| kms.deleteKey | kms/page.tsx, key-detail-client.tsx | kms | DELETE /kms/keys/{name}?pendingWindowDays=&force= | served | implemented |
| kms.rotateKey | kms/page.tsx | kms | POST /kms/keys/{id}/rotate | served | implemented |
| kms.exportKey | kms/page.tsx | kms | POST /kms/keys/{id}/export | - | **unimplemented** |
| kms.encrypt | key-detail-client.tsx | kms | POST /kms/encrypt (key in body) | - (server: `/kms/encrypt/{name}`) | **unimplemented** |
| kms.decrypt | key-detail-client.tsx | kms | POST /kms/decrypt | - (server: `/kms/decrypt/{name}`) | **unimplemented** |
| kms.sign | key-detail-client.tsx | kms | POST /kms/sign | - (server: `/kms/sign/{name}`) | **unimplemented** |
| kms.verify | key-detail-client.tsx | kms | POST /kms/verify | - (server: `/kms/verify/{name}`) | **unimplemented** |
| overlay.listVNIs | (d)/networking/overlays/page.tsx, hooks/use-overlay-vteps.ts | overlay | GET /overlay/vnis | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.createVNI | overlays/page.tsx | overlay | POST /overlay/vnis | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.deleteVNI | use-overlay-vteps.ts | overlay | DELETE /overlay/vnis/{vni} | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.listVTEPs | use-overlay-vteps.ts | overlay | GET /overlay/vteps | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.getVTEP | use-overlay-vteps.ts | overlay | GET /overlay/vteps/{nodeId} | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.listTunnels | use-overlay-vteps.ts | overlay | GET /overlay/tunnels | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.getTunnelStats | use-overlay-vteps.ts | overlay | GET /overlay/tunnels/stats | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.listRemoteMACs | use-overlay-vteps.ts | overlay | GET /overlay/macs | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.forgetMAC | use-overlay-vteps.ts | overlay | DELETE /overlay/macs | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| platform.getHealth | dashboard, (d)/platform/events, health, metrics, services | platform | GET /platform/health | served | implemented |
| platform.getMetrics | dashboard, health, metrics | platform | GET /platform/metrics | served | implemented |
| platform.getSystemInfo | health, metrics | platform | GET /platform/system | served | implemented |
| pxe.listDevices | (d)/networking/pxe/page.tsx | pxe | GET /pxe/devices | served | **not-configured** (no `pxe:` section; the service answers `SERVICE_NOT_CONFIGURED`) |
| pxe.getStatus | pxe/page.tsx | pxe | GET /pxe/status | served | **not-configured** (no `pxe:` section; the service answers `SERVICE_NOT_CONFIGURED`) |
| pxe.registerDevice | pxe/page.tsx | pxe | POST /pxe/devices | served | **not-configured** (no `pxe:` section; the service answers `SERVICE_NOT_CONFIGURED`) |
| sdn.listBridges | (d)/networking/sdn, flows, ports, vlans | sdn | GET /sdn/bridges | served | implemented |
| sdn.createBridge | sdn/page.tsx | sdn | POST /sdn/bridges | served | implemented |
| sdn.listPorts | ports/page.tsx | sdn | GET /sdn/bridges/{name}/ports | served | implemented |
| sdn.addPort | ports/page.tsx | sdn | POST /sdn/bridges/{name}/ports | served | implemented |
| sdn.deletePort | ports/page.tsx | sdn | DELETE /sdn/bridges/{name}/ports/{port} | served | implemented |
| sdn.listFlows | sdn/page.tsx, flows/page.tsx | sdn | GET /sdn/bridges/{name}/flows | served | implemented |
| sdn.addFlow | flows/page.tsx | sdn | POST /sdn/bridges/{name}/flows | served | implemented |
| sdn.deleteFlow | flows/page.tsx | sdn | DELETE /sdn/flows | served | implemented |
| sdn.listVLANs | vlans/page.tsx | sdn | GET /sdn/bridges/{id}/vlans | served | implemented |
| sdn.createVLAN | vlans/page.tsx | sdn | POST /sdn/bridges/{id}/vlans | served | implemented |
| sdn.deleteVLAN | vlans/page.tsx | sdn | DELETE /sdn/bridges/{b}/vlans/{vlan} | - (server: `DELETE /sdn/vlans/{vlan_id}`) | **unimplemented** |
| tenant.getTenant | dashboard, (d)/tenant/page.tsx | tenant | GET /tenants/{id} | served | implemented |
| tenant.getQuotas | (d)/tenant/quotas/page.tsx | tenant | GET /tenants/{id}/quotas | served | implemented |
| tenant.getUsage | quotas/page.tsx | tenant | GET /tenants/{id}/usage | served | implemented |
| tpm.getInfo | (d)/tpm/lockout, nvram, status | tpm | GET /tpm/info | served | implemented |
| tpm.getEK | tpm/keys, status | tpm | GET /tpm/ek | served | implemented |
| tpm.getSRK | tpm/keys, status | tpm | GET /tpm/srk | served | implemented |
| tpm.getEKCertificate | tpm/keys | tpm | GET /tpm/ek/certificate | served | implemented |
| tpm.getEventLog | (d)/tpm/eventlog/page.tsx | tpm | GET /tpm/eventlog | served | implemented |
| tpm.getPCRs | (d)/tpm/pcrs/page.tsx | tpm | POST /tpm/pcrs | served | implemented |
| tpm.readNVRAM | nvram | tpm | GET /tpm/nvram/{index} | served | implemented |
| tpm.defineNVRAM | nvram | tpm | POST /tpm/nvram | served | implemented |
| tpm.writeNVRAM | nvram | tpm | PUT /tpm/nvram/{index} | served | implemented |
| tpm.undefineNVRAM | nvram | tpm | DELETE /tpm/nvram/{index} | served | implemented |
| tpm.quote | (d)/tpm/quote/page.tsx | tpm | POST /tpm/quote | served | implemented |
| tpm.verifyQuote | quote/page.tsx | tpm | POST /tpm/quote/verify | served | implemented |
| tpm.seal | (d)/tpm/seal/page.tsx | tpm | POST /tpm/seal | served | implemented |
| tpm.unseal | seal/page.tsx | tpm | POST /tpm/unseal | served | implemented |
| tpm.extendPCR | hooks/use-tpm-ops.ts | tpm | POST /tpm/pcrs/extend | served | implemented |
| tpm.makeCredential | use-tpm-ops.ts | tpm | POST /tpm/make-credential | served | implemented |
| tpm.activateCredential | use-tpm-ops.ts | tpm | POST /tpm/activate-credential | served | implemented |
| tpm.getRandom | use-tpm-ops.ts | tpm | POST /tpm/random | served | implemented |
| vpn.getStatus | (d)/networking/vpn/page.tsx | vpn | GET /vpn/status | served | implemented |
| vpn.listPeers | vpn/page.tsx | vpn | GET /vpn/peers | served | implemented |
| vpn.enrolPeer | vpn/page.tsx | vpn | POST /vpn/peers | served | implemented |
| vpn.revokePeer | vpn/page.tsx | vpn | DELETE /vpn/peers/{device_id} | served | implemented |
| vpn.listPosturePolicies | vpn/page.tsx | vpn | GET /vpn/posture-policies | served | implemented |
| vpn.getPosturePolicy | vpn/page.tsx | vpn | GET /vpn/posture-policies/{name} | served | implemented |
| vpn.setPosturePolicy | vpn/page.tsx | vpn | PUT /vpn/posture-policies/{name} | served | implemented |
| vpn.deletePosturePolicy | vpn/page.tsx | vpn | DELETE /vpn/posture-policies/{name} | served | implemented |
| vtpm.listBundles | (d)/devices/vtpm/page.tsx | vtpm | GET /vtpm/bundles | served | implemented |
| vtpm.getBundle | (d)/devices/vtpm/[id]/vtpm-detail-client.tsx | vtpm | GET /vtpm/bundles/{id} | served | implemented |
| vtpm.createBundle | features/devices/vtpm-form.tsx | vtpm | POST /vtpm/bundles | served | implemented |
| vtpm.deleteBundle | vtpm-detail-client.tsx, vtpm-table.tsx | vtpm | DELETE /vtpm/bundles/{id} | served | implemented |
| vtpm.startBundle | hooks/use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/start | served | implemented |
| vtpm.stopBundle | use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/stop | served | implemented |
| vtpm.quoteBundle | use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/quote | served | implemented |
| vtpm.sealBundle | use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/seal | served | implemented |
| vtpm.unsealBundle | use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/unseal | served | implemented |
| vtpm.extendBundlePCR | use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/pcrs/extend | served | implemented |
| vtpm.readBundlePCR | use-vtpm-runtime.ts | vtpm | GET /vtpm/bundles/{id}/pcrs?pcr_index= | served | implemented |
| quicBaaSBackup.list | (d)/storage/backup/page.tsx | quicbaas/backup | GET /quicbaas/backups | served by `quicbaasStubRoutes` | **stubbed** (fixed empty list) |
| quicBaaSBackup.create | backup/page.tsx | quicbaas/backup | POST /quicbaas/backups | served by `quicbaasStubRoutes` | **stubbed** (mutationStub) |
| quicBaaSBackup.delete | backup/page.tsx | quicbaas/backup | DELETE /quicbaas/backups/{id} | - | **unimplemented** |
| quicBaaSBackup.restore | backup/page.tsx | quicbaas/backup | POST /quicbaas/backups/{id}/restore | - | **unimplemented** |
| quicBaaSObjectStorageAdmin.listBuckets | (d)/storage/objects/page.tsx | quicbaas/object-storage-admin | GET /quicbaas/storage/buckets | served by `quicbaasStubRoutes` | **stubbed** |
| quicBaaSObjectStorageAdmin.createBucket | objects/page.tsx | quicbaas/object-storage-admin | POST /quicbaas/storage/buckets | served by `quicbaasStubRoutes` | **stubbed** |
| quicBaaSObjectStorageAdmin.deleteBucket | objects/page.tsx | quicbaas/object-storage-admin | DELETE /quicbaas/storage/buckets/{name} | served by `quicbaasStubRoutes` | **stubbed** |
| quicBaaSObjectStorage.listObjects | objects/page.tsx | quicbaas/object-storage | GET /quicbaas/storage/buckets/{b}/objects | served by `quicbaasStubRoutes` | **stubbed** |
| quicBaaSObjectStorage.putObject | objects/page.tsx | quicbaas/object-storage | POST /quicbaas/storage/buckets/{b}/objects | - | **unimplemented** |
| quicBaaSObjectStorage.getObject | objects/page.tsx | quicbaas/object-storage | GET /quicbaas/storage/buckets/{b}/objects/{key} | - (DELETE only) | **unimplemented** |
| quicBaaSObjectStorage.deleteObject | objects/page.tsx | quicbaas/object-storage | DELETE /quicbaas/storage/buckets/{b}/objects/{key} | served by `quicbaasStubRoutes` | **stubbed** |
| quicBaaSTimeSeries.query | (d)/storage/timeseries/page.tsx | quicbaas/timeseries | POST /quicbaas/timeseries/query | - | **unimplemented** |
| quicBaaSTimeSeries.aggregate | timeseries/page.tsx | quicbaas/timeseries | POST /quicbaas/timeseries/aggregate | - | **unimplemented** |
| quicBaaSTimeSeries.deleteRange | timeseries/page.tsx | quicbaas/timeseries | POST /quicbaas/timeseries/delete | - | **unimplemented** |
| ntp status (api client) | hooks/use-ntp.ts | - | GET /ntp/status | served | implemented |
| ntp sources (api client) | use-ntp.ts | - | GET /ntp/sources | served | implemented |
| ntp step (api client) | use-ntp.ts | - | POST /ntp/step | served | implemented |

### B. Raw `fetch(` calls

| Caller | Route | Server | Status |
|---|---|---|---|
| (d)/compute/images/page.tsx | GET /api/v1/compute/images | served | implemented |
| (d)/compute/images/page.tsx | DELETE /api/v1/compute/images/{ref} | served | implemented |
| (d)/devices/idevid/page.tsx | GET /api/v1/idevid | served | implemented |
| (d)/devices/idevid/page.tsx | GET /api/v1/idevid/expiring | served | implemented |
| (d)/networking/ipam/page.tsx | GET /api/v1/sdn/gateway/ipam/pools | served | implemented |
| (d)/networking/ipam/page.tsx | GET /api/v1/sdn/gateway/ipam/allocations?pool_id= | served | implemented |
| (d)/networking/ipam/page.tsx | PUT /api/v1/sdn/gateway/ipam/pools/{id} | served | implemented |
| (d)/networking/ipam/page.tsx | POST /api/v1/sdn/gateway/ipam/pools | served | implemented |
| (d)/networking/ipam/page.tsx | DELETE /api/v1/sdn/gateway/ipam/pools/{id} | served | implemented |
| (d)/networking/zones/page.tsx | GET /api/v1/sdn/zones | served | implemented |
| (d)/networking/zones/page.tsx | PUT /api/v1/sdn/zones/{name} | served | implemented |
| (d)/networking/zones/page.tsx | POST /api/v1/sdn/zones | served | implemented |
| (d)/networking/zones/page.tsx | DELETE /api/v1/sdn/zones/{name} | served | implemented |
| (d)/platform/config/page.tsx | GET /api/v1/platform/config | served | implemented |
| (d)/platform/config/page.tsx | GET /api/v1/platform/config/snapshots | served | implemented |
| (d)/platform/config/page.tsx | POST /api/v1/platform/config/snapshots | served | implemented |
| (d)/platform/config/page.tsx | POST /api/v1/platform/config/snapshots/{id}/rollback | served | implemented |
| (d)/platform/config/page.tsx | DELETE /api/v1/platform/config/snapshots/{id} | served | implemented |
| (d)/platform/config/page.tsx | POST /api/v1/platform/config/reload | served | implemented |
| (d)/platform/logs/page.tsx | GET /api/v1/platform/logs/services | served | implemented |
| (d)/platform/logs/page.tsx | GET /api/v1/platform/logs?… | served | implemented |
| app/admin/invitations/page.tsx | GET /api/v1/invitations | served | implemented |
| app/admin/invitations/page.tsx | POST /api/v1/invitations | served | implemented |
| app/admin/invitations/page.tsx | DELETE /api/v1/invitations/{id} | served | implemented |
| app/admin/tenant/page.tsx | GET /api/v1/tenant | - (only `/tenants`) | **unimplemented** |
| app/auth/login/page.tsx | POST /api/v1/login | served | implemented (password login is closed: every request answers 403) |
| app/auth/login/page.tsx | POST /api/v1/webauthn/login/begin | served | implemented |
| app/auth/login/page.tsx | POST /api/v1/webauthn/login/finish | served | implemented |
| app/auth/webauthn/page.tsx | POST /api/v1/webauthn/registration/begin | served | implemented |
| app/auth/webauthn/page.tsx | POST /api/v1/webauthn/registration/finish | served | implemented |
| app/auth/webauthn/page.tsx | POST /api/v1/webauthn/login/begin | served | implemented |
| app/auth/webauthn/page.tsx | POST /api/v1/webauthn/login/finish | served | implemented |
| components/security/add-factor-wizard.tsx | POST /api/v1/users/{id}/factors/mtls/issue-cert | - | **unimplemented** |
| components/security/add-factor-wizard.tsx | POST /api/v1/webauthn/register/begin | - (server: `/webauthn/registration/begin`) | **unimplemented** |
| hooks/use-registry.ts | GET /api/v1/compute/images/status | served | implemented |
| hooks/use-registry.ts | GET /v2/{name}/tags/list | served by the `/v2` registry router | implemented |
| hooks/use-registry.ts | DELETE /v2/{name}/manifests/{ref} | served by the `/v2` registry router | implemented |
| hooks/use-reported-gateways.ts | GET /api/v1/gateway/state | served | implemented |
| utils/auth-factors-api.ts | GET /api/v1/users/{id}/factors | served by `quicbaasStubRoutes` | **stubbed** (fixed empty list) |
| utils/auth-factors-api.ts | POST /api/v1/users/{id}/factors | - | **unimplemented** |
| utils/auth-factors-api.ts | DELETE /api/v1/users/{id}/factors/{fid} | - | **unimplemented** |
| utils/auth-factors-api.ts | PUT /api/v1/users/{id}/factors/{fid}/rotate | - | **unimplemented** |
| utils/auth-factors-api.ts | PATCH /api/v1/users/{id}/factors/{fid}/label | - | **unimplemented** |
| utils/auth-factors-api.ts | PUT /api/v1/tenants/{t}/security/mfa-policy | - | **unimplemented** |
| utils/auth-factors-api.ts | HEAD /api/v1/auth/mtls/probe | - | **unimplemented** |

### Counts per status

| Table | implemented | unimplemented | stubbed | not-configured | Rows |
|---|---|---|---|---|---|
| A | 151 | 15 | 7 | 12 | 185 |
| B | 35 | 9 | 1 | 0 | 45 |
| Total | 186 | 24 | 8 | 12 | 230 |

The default configuration enables `sdn`, `sdn.gateway` and `ntp`. It leaves
`sdn.overlay` off and has no `pxe:` section.

### Handlers that need a backend

- **Invitations**: `InvitationGRPCService` answers `Unimplemented` until the
  daemon hands it an invitation service with `SetService`.
- **ca.getCRL**: `CAGRPCService` answers `Unimplemented` when the configured CA
  cannot generate a CRL.
- **Stubs**: `quicbaasStubRoutes` in `pkg/webservice/v1/router.go` registers the
  fixed-data handlers. A stubbed create echoes the request body and a
  stubbed delete answers `deleted: true`; neither stores or removes anything.

### Calls the server does not serve

- `ca.downloadCertificatePEM`: `GET /ca/certificates/{serial}/download`
- `iam.assignRole`: `POST /iam/tenants/{t}/users/{id}/roles` (server: `.../roles/{role}`)
- `kms.exportKey`: `POST /kms/keys/{id}/export`
- `kms.encrypt`: `POST /kms/encrypt` (server: `/kms/encrypt/{name}`)
- `kms.decrypt`: `POST /kms/decrypt` (server: `/kms/decrypt/{name}`)
- `kms.sign`: `POST /kms/sign` (server: `/kms/sign/{name}`)
- `kms.verify`: `POST /kms/verify` (server: `/kms/verify/{name}`)
- `sdn.deleteVLAN`: `DELETE /sdn/bridges/{b}/vlans/{vlan}` (server: `DELETE /sdn/vlans/{vlan_id}`)
- `quicBaaSBackup.delete`: `DELETE /quicbaas/backups/{id}`
- `quicBaaSBackup.restore`: `POST /quicbaas/backups/{id}/restore`
- `quicBaaSObjectStorage.putObject`: `POST /quicbaas/storage/buckets/{b}/objects`
- `quicBaaSObjectStorage.getObject`: `GET /quicbaas/storage/buckets/{b}/objects/{key}` (DELETE only)
- `quicBaaSTimeSeries.query`: `POST /quicbaas/timeseries/query`
- `quicBaaSTimeSeries.aggregate`: `POST /quicbaas/timeseries/aggregate`
- `quicBaaSTimeSeries.deleteRange`: `POST /quicbaas/timeseries/delete`
- `GET /api/v1/tenant` (only `/tenants`)
- `POST /api/v1/users/{id}/factors/mtls/issue-cert`
- `POST /api/v1/webauthn/register/begin` (server: `/webauthn/registration/begin`)
- `POST /api/v1/users/{id}/factors`
- `DELETE /api/v1/users/{id}/factors/{fid}`
- `PUT /api/v1/users/{id}/factors/{fid}/rotate`
- `PATCH /api/v1/users/{id}/factors/{fid}/label`
- `PUT /api/v1/tenants/{t}/security/mfa-policy`
- `HEAD /api/v1/auth/mtls/probe`

---

## 10. Versioning

REST under `/api/v1`; the Swagger annotations in `webserver_v1.go` declare
`@BasePath /api/v1` and declare no `@schemes`. The OCI `/v2` routes
carry the **distribution specification's** version, not the platform's
([`docs/registry/api.md`](../registry/api.md)).

**Nothing in this feature is deprecated.** The one shape to be aware of is the
dual configuration key: `webservices:` (plural, a list) and `webservice:`
(singular, one entry) both parse, and the singular is copied into the plural
when the plural is empty ([engineering.md](engineering.md) §6).

## 11. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — the six transports and the
  authorization picture
- [`docs/iam/`](../iam/) — WebAuthn credentials, users, roles, the middleware
- [`docs/registry/api.md`](../registry/api.md) — the `/v2` surface
- [`docs/proxy/api.md`](../proxy/api.md) — the authenticating proxy's API
