# Web Server — Architecture

> **Status: NORMATIVE** · Scope: `pkg/webserver/`, `pkg/webservice/` · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.
> The console that this server can serve is built in its own repository, trusted-platform-console.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. The problem

The platform's control surface is a REST API. Somebody has to serve a browser
UI for it, and the two obvious ways to do that are both wrong for this product:

- **Ship the UI as a separate service.** Now an air-gapped install needs two
  artifacts, two TLS identities, two lifecycles, and a CORS relationship
  between them. An appliance you install from an ISO cannot have half of itself
  on a CDN.
- **Server-render it.** A Node runtime inside the trusted control plane is an
  additional attack surface and an additional supply chain, sitting next to the
  TPM and the CA.

What the product needs is a UI that is *bytes* — no runtime, no second service
— served by the same process, over the same TLS identity, out of the same
binary. A site that wants no UI runs a binary that has none.

## 2. The shape chosen

**A statically exported console, served by the platform's own HTTP server and
compiled into the binary by one build tag, `webui`.** The console is built in the
trusted-platform-console repository; this repository holds the server.

Two pieces:

| Piece | What it is |
|---|---|
| `pkg/webserver/embed/` | A build-tag switch that either embeds `dist/` into the binary or leaves the FS nil |
| `pkg/webservice/` | `WebServerV1` — HTTP/1.1 + HTTP/2 + HTTP/3 server, virtual hosts, the console under the tag, the API documentation, CORS, the `/api/v1` mount and the OCI `/v2` mount |

**The tag decides, and nothing else does.** With `webui` the binary holds the
console's files and its handler. Without it, the headless build, the binary
holds neither, and it answers a console path as any path it does not know. No
configuration key and no file on disk changes that. The API, the virtual hosts
and the documentation under `/swagger/` are the same in both builds.

**One server, one certificate, one port pair.** The console and the REST API
are the same listener: `/api/v1/...` goes to the API router, `/swagger/` to the
documentation, and the rest to the console. The console needs no
CORS rule because it has the same origin as the API.

### 2.1 Static export means the URL space is a directory tree

A static export turns `/devices` into `devices/index.html`. That is why the
server's fallback logic is more than "serve index.html": a static export of
a dynamic route like `/devices/[id]` pre-renders exactly one literal segment,
`__placeholder__`, and no directory exists for a real ID at runtime.

The console's handler and a virtual host therefore walk the requested path from
the deepest segment up, looking for a sibling `__placeholder__/index.html`
(`findPlaceholderFallbackIn` for the embedded console, `findPlaceholderFallbackFS`
for a virtual host's directory), and serve that so the client component can hydrate and read the real ID
out of the URL. At each segment they first keep the segments after it, so
`devices/bmc/7/users` finds `devices/bmc/__placeholder__/users/index.html`,
and only then drop them and try `devices/bmc/__placeholder__/index.html`.

Without this, a request for a detail page would fall through to `/index.html`
and the browser would show the start page instead.

### 2.2 The SPA fallback has an exclusion list

`apiPathPrefixes` — `/api/`, `/v1/`, `/v2/`, `/.well-known/` — and
`staticAssetPathPrefixes` — `/_next/`, `/static/` — never fall back to the SPA
shell (`isNonSPAPath`). A miss under an API prefix returns a **JSON** 404
(`{"error","path","message"}`); a miss under a static-asset prefix returns a
plain 404.
Without this a REST client would receive HTML for a mistyped endpoint.

## 3. Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **A separately deployed frontend service** | Two artifacts, two TLS identities, a real CORS boundary, and an install path that cannot be a single ISO. |
| **Server-side rendering** | A Node runtime inside the control plane: a second supply chain and a second attack surface beside the TPM and CA. A static export needs no runtime. |
| **Embedding always** | A site that wants no console would still run a binary with one. `WITH_WEBUI` is **off by default**, and the headless binary has no code that serves a page. |
| **Serving the console from disk** | A directory would decide whether a node has a console, and a measurement of the binary would not cover it. A listener serves nothing from its own `home` but the documentation. |
| **Serving the SPA shell for every miss** | REST clients would receive HTML for a mistyped endpoint. §2.2. |
| **Serving `/index.html` for unmatched dynamic routes** | The browser would show the start page instead of the detail page. §2.1. |
| **Mounting the OCI distribution API under `/api/v1`** | The distribution specification mandates `/v2/` at the host root; under `/api/v1` a `docker pull` against the registry fails. It is registered on the root router before the API subrouter. |

## 4. Component boundaries

| Piece | Package / path | Owner |
|---|---|---|
| HTTP/S server, virtual hosts, route order | `pkg/webservice/webserver_v1.go` | this repo |
| Console handler, and its headless answer | `pkg/webservice/console.go` (`webui`), `console_headless.go` | this repo |
| API documentation under `/swagger/` | `pkg/webservice/documentation.go` | this repo |
| Files of a virtual host | `pkg/webservice/static.go` | this repo |
| Web service configuration schema | `pkg/webservice/v1/config.go` | this repo |
| Built-in defaults (`DefaultConfig`, RSA/ECDSA/Ed25519 variants) | `pkg/webservice/types.go` | this repo |
| Virtual-host round-robin | `pkg/webservice/loadbalancer.go` | this repo |
| mTLS client / signer helpers | `pkg/webservice/mtls_client.go`, `mtls_signer.go` | this repo |
| `/api/v1` route registration | `pkg/webservice/v1/router.go`, `pkg/webservice/v1/router/` | this repo |
| Service registry and its status endpoint | `pkg/webservice/v1/service_registry.go` | this repo |
| Route capabilities endpoint | `pkg/webservice/v1/capabilities.go` | this repo |
| CORS, mTLS, IAM and tenant middleware | `pkg/webservice/v1/middleware/` | this repo |
| JWT issue / refresh | `pkg/webservice/v1/jwt/` | this repo |
| Response envelope | `sdk/go/wire/restwire/` (type), `pkg/webservice/v1/response/` (writer) | this repo |
| Embed switch | `pkg/webserver/embed/embed.go`, `embed_web.go` | this repo |
| Console | trusted-platform-console | separate repository |
| JavaScript/TypeScript SDK | `sdk/javascript` (`trusted-platform-sdk`) | this repo, separate feature |
| **Certificate issuance and TLS config for the listener** | the CA, through `go-quicbaas/sdk/go/xkms/acme` | **not this repo** |
| **Certificate hot reload** | `pkg/bootstrap.CertReloader` | this repo, separate feature |
| **WebAuthn service** | `pkg/webservice/v1/...` registry-wired; the credential model is IAM's — [`docs/iam/`](../iam/) | this repo, separate feature |
| **Everything under `/api/v1/<service>`** | each service's own feature folder | this repo, separate features |
| **The health probes** | `pkg/api/healthprobe` — [`docs/health/`](../health/) | this repo, separate feature |
| **The OCI `/v2` surface** | `pkg/webservice/v1/rest/registry` — [`docs/registry/`](../registry/) | this repo, separate feature |
| **The ISO installer that lays down `public_html`** | `pkg/installer/` | this repo, separate feature |

**This folder documents the server, not the API it serves.**
Route inventories for individual services belong to those services' folders;
the transport model belongs to [`docs/daemon/api.md`](../daemon/api.md).

### 4.1 This is not the trusted reverse proxy

`WebServerV1` contains its own reverse proxy: a virtual host with
`proxy.backends` set gets `httputil.NewSingleHostReverseProxy` behind
`RoundRobinBalancer()` (`webserver_v1.go: reverseProxyHandler`). It is
**unauthenticated** — it applies no auth chain, no zone check, no attestation
gate, and no identity header injection. It is a convenience for fronting a
sibling service on a virtual host, and it is a different thing from
[`docs/proxy/`](../proxy/), which is the authenticating trusted proxy that runs
in `gatewayd`.

Do not reach for the virtual-host proxy when the requirement is
authentication. It cannot do it.

Only `virtual-hosts[].proxy` exists; a web service entry has no `proxy` key of
its own.

## 5. Data flow

### 5.1 Build and delivery

```
   console build output (trusted-platform-console)
              │
              ▼
   pkg/webserver/embed/dist
   (make build WITH_WEBUI=1, tag webui)
              │
              ▼
   compiled into the binary (embed.WebFS)
```

`make swagger` and `make swagger-ui` write the OpenAPI document and the Swagger
UI to `public_html/swagger/`. The binary does not hold them: both builds read
them from `<home>/swagger`.

A build with the `webui` tag and no `dist/index.html` does not compile, so a
binary with the tag always has a console to serve. A build without the tag
serves none.

`platformctl iso create --webui` and the installer still copy a console to
`/var/lib/trusted-platform/public_html`. The server does not serve that copy.

### 5.2 A request arriving at the web server

1. **Listener.** Plain HTTP on `port` (a redirect to the TLS port);
   when `tls-port > 0`, additionally HTTPS on TCP **and HTTP/3 on UDP at the
   same port number**. ALPN is `["h3", "h2", "http/1.1"]`; every response
   of the TLS listeners carries `Alt-Svc: h3=":<tls-port>"; ma=86400`. Each TCP listener is capped at
   `max-connections` when set (always on the `edge` and `provisioning`
   surfaces, where the default is 4096). Those two surfaces also limit request
   headers to 64 KiB unless `max-header-bytes` says otherwise. On every surface
   `read-timeout`, `write-timeout` and `idle-timeout` default to 5, 30 and 120
   seconds. **Residual risk:**
   the cap counts TCP connections only; QUIC connections over UDP are not
   counted (quic-go exposes no server-side connection cap), so both
   surfaces bound each HTTP/3 connection to 100 streams instead, and the
   per-source rate limit still applies to every request.
2. **Rate limit**, when configured: a per-source
   token bucket (`pkg/security/ratelimit`) answers `429` before any handler.
   The `edge` and `provisioning` surfaces have one by default, 50 requests a
   second with a burst of 100. A `rate-limit` block replaces it, and
   `requests-per-second: 0` in that block turns it off.
3. **CORS** middleware, when `cors:` is configured — globally, and/or per
   virtual host.
4. **Virtual hosts** — registered **before every path route**, each
   matched by an allowlist of its configured names (exact, or a `*.suffix`
   wildcard by one label; `hostSetMatcher`), each either the static handler
   for its directory or the unauthenticated proxy. A virtual host owns its
   Host entirely: a request for it never falls through to this server's own
   API routes, on any surface. A static virtual host serves the files of its
   own directory below `home`, in both builds. One that names no directory of
   its own refuses to start (`ErrVirtualHostHome`).
5. **The surface** (`surface: full`, the default):
   - `/health`, `/health/live`, `/health/ready` — the unauthenticated health
     probes, on the root router ([`docs/health/`](../health/)).
   - `/v2/...` — the OCI distribution surface, on the root router, only when
     the handler registry supplies a backend; every route behind the v1
     router's caller gate and admin chain (`RegisterRootRoutes`). A
     mount that cannot be gated is a startup failure, not a degraded node.
   - `/v1/ca/bootstrap` — the canonical trust-bootstrap bundle.
   - `/api/v1/...` — the API subrouter; 31 route groups registered in a
     fixed order. When a service is not configured, some groups (CA, DNS and
     compute, for example) answer `503` and are listed as unconfigured at
     `/api/v1/platform/service-registry`. The others (WebAuthn, ACME and TPM,
     for example) mount no route, and a request gets the JSON `404`.
     `/api/v1/capabilities` lists what the mounted route table offers.
     The `/api/v1/quicbaas/...` routes are placeholders with no backend behind
     them, and that list reports them as blocked on integration.
   - `/swagger/...` — the API documentation from `<home>/swagger`.
   - Everything else — the console in a `webui` build, the unknown-path answer
     in a headless one.

   **`surface: edge`** mounts none of that. A public edge listener
   carries the virtual hosts above, the ACME group under `/api/v1/acme`
   **only when this node has an ACME server** (the control plane does; a
   gateway node does not, and its edge is a pure reverse-proxy listener), and
   the plaintext redirect. Its catch-all answers `404` for a path it does not
   mount on a host it serves, and `421 Misdirected Request` for any other
   host — never the SPA. An edge with neither an ACME server nor a virtual
   host would mount nothing and refuses to start (`ErrEdgeSurfaceEmpty`); an
   unknown `surface` value refuses to start (`ErrUnknownSurface`).

   **`surface: provisioning`** mounts only the unauthenticated
   boot-time `GET /api/v1/platform/devices/config` and the plaintext redirect. Every
   other path gets the unknown-route `404`, and no other surface mounts that
   route. Its address is its trust boundary. Startup refuses the listener
   unless `bind-host` is an IP literal inside the provisioning zone that
   `sdn.environment` numbers (`ErrProvisioningBindHostOutsideZone` and its
   siblings in `pkg/webservice/provisioning.go`). It also refuses a
   provisioning listener that has no `tls-port` or that names virtual hosts.
   The listener takes the edge limits. Without a device-profile service it would mount
   nothing, and it refuses to start (`ErrProvisioningSurfaceEmpty`).

A path that no route claims resolves in this order: rewrite rules → `/swagger/`
→ the console. The console and a virtual host resolve a file in this order:
exact file → directory
index → non-SPA exclusion (JSON or plain 404) → `__placeholder__` fallback →
SPA index → 404. The embedded console differs in one point: a directory
without an index file answers 404 at once.

### 5.3 A login

The WebAuthn login ceremony (`/api/v1/webauthn/login/begin`, then `finish`)
returns a JWT that this server signs. `/api/v1/login` answers 403
([api.md](api.md) §5). A client sends it with each request; the server verifies its
signature and expiry on each protected route (§6.2).

## 6. Trust boundaries

### 6.1 Where TLS terminates

**On `WebServerV1`'s HTTPS/H3 listeners, in the platform process.** The
`tls.Config` comes from the CA — `ServerTLSConfig`, or `TLSConfigWithXSigner`
when `certificate.acme.cross-sign` is configured — not from files on disk.
When a certificate is present, `bootstrap.CertReloader` is installed as
`GetCertificate`, so rotation happens without a restart.

The listener accepts TLS 1.3 only. It asks for a client certificate but does
not require one: a browser without a certificate connects as usual, and a
certificate that is presented must chain to the platform's CAs or the
handshake fails.

**The plain-HTTP listener on `port` is a redirect to `tls-port`** and mounts
nothing else: a request for the console or the API in the clear is
answered with a permanent redirect and never a page, a route or a 401 inviting
a credential. Without a TLS port the plaintext listener may carry the router
only when `bind-host` is loopback; an exposed plaintext-only webservice refuses
to construct (`ErrPlaintextExposure`). `port: 0` opens no plaintext listener.

**`webservices[].certificate` and `webservices[].key`** select the identity and
its storage; the defaults put the key in the TPM
(`StoreType: StoreTPM2`, `PlatformPolicy: true`) for the RSA and ECDSA
profiles, and in software for Ed25519 (`PlatformPolicy: true` as well).

### 6.2 Where token validation happens

**In middleware, on the `/api/v1` router, per protected route.** The precedence
is fixed (`Router.authMiddleware`):

1. **Broker platform-token validator** when `jwt.platform-token.enabled` — the
   pure-validator inbound path. Verifies the signature against the broker JWKS
   by `kid`, checks `iss`/`aud`/`exp`, binds the DPoP proof
   to the token's `cnf.jkt`, and maps `scp` → RBAC and `tenant_id` → row-level
   security. A request without a DPoP proof is refused unless `allow-bearer`
   is set.
2. **Locally minted JWT handler** otherwise.

The WebAuthn handler is not a candidate: its `Verify` authenticates nothing.

Same statement as the rest of the platform: **this is a broker-token validator,
not a token-authorization decision point.** It enforces the `scp` claim
itself. `authz-mode: hybrid`, the default, and `online` add RFC 7662
introspection for liveness and revocation, which is still asking the broker
rather than deciding locally. Both need `introspection-url`; `offline` does
without the check. Embedded OPA (`pkg/policy/opa`) is used elsewhere in the platform —
workload admission, attestation evidence, proxy authz
([`docs/proxy/`](../proxy/)) — and **is not in this server's request path**.

The locally minted JWT, issued by a WebAuthn login, is the alternative for
deployments with no broker. With `jwt.platform-token.enabled` the server
registers no WebAuthn login, because the broker validator would refuse the token
that the login returns.

### 6.3 Session lifetime

A locally minted token is valid for `webservices[].jwt.expiration` **minutes**,
default **60** (`pkg/webservice/v1/jwt/service.go`). `/api/v1/login/refresh`
exchanges a valid token for a new one when the token names a platform user (the
`uid` claim). A session from a WebAuthn login carries no `uid`, so the refresh
answers `401` and the client logs in again
([`docs/auth/architecture.md`](../auth/architecture.md)).

### 6.4 The rest

1. **Browser → server.** Everything from the browser is untrusted. Multi-tenancy
   is enforced **server-side** from the token's `tenant_id`; what a
   client displays or hides has no effect.
2. **Virtual-host proxy → backend.** Unauthenticated and unauthorised. §4.1.
3. **Host header.** The `full` surface applies no general `Host` check.
   Virtual hosts match an allowlist of their configured names
   (`hostSetMatcher`); the plaintext redirect and the `edge` catch-all answer
   `421` for a host outside `servedHosts()`. Virtual-host dispatch is by
   `Host`, so a misconfigured host list is a routing question, not an
   authorization one.
4. **Filesystem serving.** A virtual host's request paths are `filepath.Clean`ed
   and joined onto its directory, which start-up keeps below the listener's
   `home`. The documentation is read through an `os.Root`, which also refuses a
   link that leaves `<home>/swagger`. The console is a `fs.Sub` of the compiled
   `dist/`.
5. **The console is part of the binary.** A measurement of a `webui` binary
   covers its console, and no console is served from outside that measurement.
6. **Default index generation.** `ensureDirectoryExists` creates a missing
   virtual-host directory and writes a placeholder index file where none
   exists. A typo in a virtual host's `home` produces a working "Welcome to …" page rather than an error.

## 7. What this feature deliberately does not do

- **It does not render on the server.** No SSR, no ISR, no Node runtime in the
  platform.
- **It does not authenticate the virtual-host reverse proxy.** §4.1.
- **It does not serve anything but the HTTPS redirect on the plain port** when
  a TLS port exists; `port: 0` disables the plain listener entirely.
- **It does not hot-reload the console.** The console changes with the binary;
  the pages of a virtual host and the documentation change when you copy files.
- **It does not own the API it serves.** Route groups belong to their features.
- **It does not offer a CLI of its own.** [cli.md](cli.md).
- **It does not expose any of its own behavior on gRPC, QUIC, Unix, MCP or the
  embedded transport.** [api.md](api.md) records the whole surface as
  REST only.

## 8. Related

- [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — the six transports and the
  authorization picture; this server is the REST one
- [`docs/iam/`](../iam/) — WebAuthn credentials, users, roles
- [`docs/registry/`](../registry/) — the OCI `/v2` surface this server mounts
- [`docs/proxy/`](../proxy/) — the *authenticating* reverse proxy, which this is
  not
