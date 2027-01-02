# Web Server — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/webserver/`, `pkg/webservice/` · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.
> The console that this server can serve is built in its own repository, trusted-platform-console.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. Package layout

### 1.1 `pkg/webserver/embed/` — one build tag, one decision

| File | Build tag | Contents |
|---|---|---|
| `embed.go` | `!webui` | `var WebFS fs.FS` = nil; `IsEmbedded() bool` = false |
| `embed_web.go` | `webui` | `//go:embed *dist/index.html all:dist`; `init()` sets `WebFS = fs.Sub(webDist, "dist")`; `IsEmbedded()` = true |
| `embed_test.go`, `embed_stub_test.go`, `embed_web_test.go` | —, `!webui`, `webui` | |

`dist/` is not tracked. With the tag and no `dist/index.html` the compiler stops
and names that file. The leading `*` of the first pattern is there for that
message: Go resolves the patterns in sorted order and reports the first that
matches nothing, which would otherwise be `all:dist`.

`init()` **panics** if `fs.Sub` fails. That is correct: a binary built with the
tag and a broken `dist/` must not start.

The Makefile checks that `pkg/webserver/embed/dist` holds a built console before
it builds with the tag (§8.1).

### 1.2 `pkg/webservice/` — the server

| File | Holds |
|---|---|
| `webserver_v1.go` | `WebServerV1`, `NewWebServerV1`, `Run`, `Shutdown`, `buildRoutes`, `serveUnclaimedPath`, `registerVirtualHosts`, `isNonSPAPath`, `reverseProxyHandler`, `startHTTP`, `startHTTPS`, `plaintextHandler`, `redirectToTLS`, `servedHosts`, `debugRoutes`, `CertReloader`, `ReloadCertificate`, `ensureDirectoryExists`, `createDefaultIndexFile`, `addAltSvcHeader` |
| `console.go` (`webui`) | `serveConsole`, which serves the embedded console; `findPlaceholderFallbackIn`, `serveEmbeddedFile` |
| `console_headless.go` (`!webui`) | `serveConsole`, which answers an unknown path |
| `documentation.go` | `serveDocumentation`: `/swagger/` from `<home>/swagger` |
| `static.go` | The files of a virtual host: `validateVirtualHostHomes`, `serveStaticFiles`, `findPlaceholderFallbackFS`; `rewritePath` for every caller |
| `types.go` | `DefaultConfig`, `DefaultConfigRSA`, `DefaultConfigECDSA`, `DefaultConfigEd25519` |
| `edge.go` | Surface and listener limits: `resolveSurface`, `resolveLimits`, `ListenerLimits`, the `Edge*` defaults, the rate limiter, `misdirectedUnlessServed`; `ErrUnknownSurface`, `ErrEdgeSurfaceEmpty`, `ErrProvisioningSurfaceEmpty` |
| `provisioning.go` | `ValidateProvisioningSurface` and its typed errors |
| `cert_reload_errors.go` | Typed errors for certificate hot-reload |
| `loadbalancer.go` | `LoadBalancerFunc`, `RoundRobinBalancer` |
| `mtls_client.go`, `mtls_signer.go` | mTLS client and signer helpers |
| `util.go`, `errors.go` | helpers; `WrappedError`, `ErrVirtualHostHome` |

`pkg/webservice/v1/` — configuration, routing and middleware:
`config.go`, `types.go`, `errors.go`, `authz.go`, `router.go`, `registry.go`,
`service_registry.go`, `capabilities.go`, `keycache.go`, `attestation_capture.go`,
`router/` (per-group routers), `middleware/` (`adapter.go`, `cors.go`,
`mtls.go`, `iam/`, `tenant/`), `jwt/`, `response/`, `rest/<service>/`, `device/`, `bmc/`,
`login/`, `webauthn/`, `adminclaim/`, `system/`.

## 2. Exported surface

```go
// pkg/webserver/embed
var  WebFS fs.FS
func IsEmbedded() bool

// pkg/webservice
func NewWebServerV1(
    ctx context.Context, debug bool, logger *logging.Logger,
    _ca trustedca.CACertificateAuthority, caConfig *trustedca.CAConfig,
    config *v1.Config, restServiceRegistry v1.RestHandlerRegistry,
    keyAttributes *xkmssdk.KeyAttributes) *WebServerV1

func (server *WebServerV1) Run()
func (server *WebServerV1) Shutdown()
func (server *WebServerV1) CertReloader() *bootstrap.CertReloader
func (server *WebServerV1) ReloadCertificate(ctx context.Context) error

type LoadBalancerFunc func(backends []string) string
func RoundRobinBalancer() LoadBalancerFunc

func ValidateProvisioningSurface(cfg *v1.Config, plan *netplan.Plan) error

var ErrLoadTlsCerts, ErrBindPort error
var ErrCertReloaderUnavailable, ErrCertReloadFailed error
```

**`NewWebServerV1` calls `logger.FatalError` when `_ca` is nil.** Construction
without a CA terminates the process; there is no error return.

**`Run()` blocks** until `Shutdown()` sends on `closeChan`. `Shutdown` allows
one 5-second context for the plaintext and TLS `http.Server.Shutdown` calls
and the HTTP/3 server. `startHTTPS` keeps the HTTP/3 server, its UDP socket and
a `done` channel in `server.h3`; `shutdownHTTP3` drains it with
`http3.Server.Shutdown(ctx)` (GOAWAY, then wait for in-flight requests), falls
back to `Close` (which aborts them) when the drain fails or the context
expires, waits on `done` for `Serve` to return, then closes the UDP socket so
the port is released. A failed step is an `ErrHTTP3Shutdown` (`drain`,
`close`, `socket`) that `Shutdown` logs.

Server timeouts (`webserver_v1.go`):
`HTTP_CLIENT_TIMEOUT` 10s, `HTTP_SERVER_READ_TIMEOUT` 5s,
`HTTP_SERVER_WRITE_TIMEOUT` 30s, `HTTP_SERVER_IDLE_TIMEOUT` 120s. The three
server values are the defaults `resolveLimits` (`edge.go`) applies when the
entry's `read-timeout`, `write-timeout` or `idle-timeout` is unset (§6).

**The write timeout applies to every response on the listener**, including any
streaming endpoint mounted under `/api/v1`. A stream that needs to run longer
than the default 30s needs a larger `write-timeout` on that entry.

`Shutdown` drains the plaintext and TLS servers and closes the rate limiter.

## 3. Invariants

1. **`buildRoutes()` builds a fresh `mux.Router` and swaps it under
   `routerMutex`**, then re-wraps it in `addAltSvcHeader`. It is called once by
   `Run()`, and is written to be safe to call again at runtime.
2. **On the `full` surface, `/v2` is registered on the root router before the `/api/v1` subrouter**,
   because the OCI distribution specification mandates the host root. It goes
   through the same `v1.Router` (`RegisterRootRoutes`) so it shares the API's
   gates; the root router is walked by its own authorization audit
   (`TestRegisterRootRoutes_EveryRouteDeniesWithoutCredential`).
3. **`/api/v1` route groups register in a fixed order**
   (`Router.RegisterRoutes`), and `/platform/service-registry` is mounted
   after every group so it observes each outcome. `GET /api/v1/capabilities`
   is mounted after it.
4. **A group whose dependency is nil records itself unconfigured rather than
   disappearing.** `serviceRegistry.requireService` / `markUnconfigured` mount a
   503 stub and record the reason, so an unconfigured service answers with
   a reason instead of a bare 404. `/platform/service-registry` is deliberately exempt —
   it would otherwise be masked by its own stub.
5. **`isNonSPAPath` is checked before any SPA fallback**, for the console and
   for a virtual host. It is `apiPathPrefixes` (`/api/`, `/v1/`, `/v2/`,
   `/.well-known/`) plus `staticAssetPathPrefixes` (`/_next/`, `/static/`).
6. **`isAPIPath` decides 404 shape**: an `apiPathPrefixes` path gets JSON,
   everything else gets `http.NotFound`.
7. **The placeholder walk goes deepest-segment-first** and stops at the first
   `__placeholder__/index` that exists.
8. **Rewrite rules are first-match-wins and then stop** (`rewritePath`). The
   pattern is matched against the cleaned request path. An invalid `regexp`
   pattern is logged and skipped, never fatal. The rules of the entry apply in
   both builds, before the documentation and the console.
9. **The build decides whether a console is served, and no configuration key
   does.** A path of a `full` listener that no route claims goes through
   `serveUnclaimedPath`: the rewrite rules, then `/swagger/`, then
   `serveConsole`. With the `webui` tag `serveConsole` reads the console in the
   binary and nothing on disk. Without the tag it answers as for a path nobody
   defined, also when a console lies in `home`. A listener serves nothing from
   its own `home` but the documentation in `<home>/swagger`.
10. **The plaintext port carries a redirect, or nothing.** With
    `tls-port > 0` the listener on `port` answers every request with a
    permanent redirect to the same path and query on the TLS port
    (`301` for GET/HEAD, `308` otherwise) and mounts no route — no API, no
    console, so no credential is ever asked for in the clear. The Location
    host is the configured spelling from `servedHosts()` — the certificate
    subject and SANs, virtual hosts, WebAuthn id and origins, CORS origins,
    the bind host and loopback — never the request's `Host` header; an
    unknown host is answered `421 Misdirected Request`, so a forged `Host`
    cannot make the redirect an open redirect. A wildcard virtual host
    (`*.apps.example.com`) matches exactly one extra label and redirects to
    that label on the configured suffix. The plaintext listener is its own
    `http.Server` (`plainServer`) and `Shutdown` drains it alongside the TLS
    server. With no TLS
    port the plaintext listener is the only listener and is allowed to carry
    the router only when `bind-host` is loopback (`127/8`, `::1`,
    `localhost`); anything else is `ErrPlaintextExposure` at construction
    and the daemon does not start. `port: 0` opens no plaintext listener.
    HTTPS is conditional on `tls-port > 0`; both bind `bind-host`
    (`WebServerV1.listener`).
11. **HTTP/3 shares the handler and the `tls.Config` with HTTPS** and binds the
    same port number over UDP.
12. **Virtual-host subrouters are registered before the global catch-all**, so
    a `Host()`-matched route wins.
13. **A virtual host with `proxy.backends` is a proxy and never serves files** —
    the two are mutually exclusive per host.
14. **`ensureDirectoryExists` runs before a virtual host that serves files is
    wired**, never for a proxied one, and creates the directory plus a templated `index.html` when missing. A failure
    logs and `continue`s to the next virtual host rather than aborting startup.
15. **A virtual host that serves files has a directory of its own below
    `home`, and both builds serve it.** `validateVirtualHostHomes` refuses an
    empty `home`, `.`, `swagger`, a directory below `swagger` and a path that
    leaves the listener's `home`. A leading `/` stands for the listener's `home`.
    The files are read through an `os.Root`: a rewrite target that leaves the
    directory by `..` and a link that leaves it are answered as an unknown path.
16. **`/swagger/` is the same in both builds**: `GET` and `HEAD` read
    `<home>/swagger` through an `os.Root`. A missing file, another method, a name
    with `..` and a link that leaves the directory are answered as an unknown
    path. A directory is answered with its `index.html`.

## 4. Fail-closed and fail-fast paths

This server's posture is **fail-fast at startup, fail-open at request time for
presentation**:

| Situation | Behavior |
|---|---|
| `_ca == nil` at construction | `NewWebServerV1` returns `CAErrNotInitialized` |
| Unknown `surface` value | `NewWebServerV1` returns `ErrUnknownSurface` |
| Plaintext-only listener off loopback | `NewWebServerV1` returns `ErrPlaintextExposure` |
| Virtual host that serves files and has no directory of its own below `home` | `NewWebServerV1` returns `ErrVirtualHostHome` |
| `edge` surface with no ACME server and no virtual hosts | `logger.FatalError(ErrEdgeSurfaceEmpty)` in `buildRoutes` |
| `provisioning` surface whose route cannot mount | `logger.FatalError(ErrProvisioningSurfaceEmpty)` in `buildRoutes` |
| TLS config or cert-reloader construction fails | `logger.FatalError` |
| `certificate.acme.cross-sign.directory` is not a parseable FQDN | `logger.FatalError` |
| HTTP or HTTPS listener cannot bind | `logger.Fatalf` |
| HTTP/3 UDP listener cannot bind | `logger.Fatalf` |
| Embedded `dist/` unusable | `panic` in `init()` |
| A service dependency is nil | 503 stub + registry entry, server starts |
| Virtual-host directory cannot be created | logged, that host skipped, server starts |
| Virtual host with no `hosts` | logged, that host skipped, server starts |
| Console or virtual-host file missing | placeholder fallback, then SPA index, then 404 |
| Console path in a build without `webui` | 404 of an unknown path |
| Documentation file missing | 404 of an unknown path, no fallback |
| Rewrite pattern invalid | logged, rule skipped |

**Authentication itself fails closed**, but not here — it is the middleware's
contract ([`docs/iam/`](../iam/)), applied per route group. This server's own
code contains no authorization decision.

**The plain-HTTP listener is a redirect.** `port: 0` disables it; with a TLS
port it serves only the HTTP→HTTPS redirect; without one it must be loopback
(§3 item 10).

## 5. Error semantics

`pkg/webservice` declares two package-level sentinels, `ErrLoadTlsCerts` and
`ErrBindPort`, and in `errors.go` `ErrVirtualHostHome{Listener, Host, Home}` and
`WrappedError{Msg, Err}` with `Unwrap`. In practice the
startup paths call `logger.Fatalf` / `logger.FatalError` directly rather than
returning these — they are available to callers, not load-bearing in `Run()`.

Request-time error shapes produced by this server (as distinct from the
services it hosts):

| Condition | Status | Body |
|---|---|---|
| Miss under `/api/`, `/v1/`, `/v2/` or `/.well-known/` | 404 | `{"error":"not found","path":"…","message":"the requested API endpoint does not exist"}` |
| Miss under `/_next/` or `/static/` | 404 | `http.NotFound` plain text |
| Any other path nobody defined, on a build without `webui` | 404 | plain text |
| Miss under `/swagger/` | 404 | plain text |
| Miss on a virtual host with no index file in its directory | 404 | plain text |
| Embedded file stat failure | 500 | `Internal Server Error` plain text |
| Virtual-host proxy with no backends | 500 | `No backend servers configured` |
| Virtual-host proxy backend URL unparseable | 500 | `Invalid backend URL` |
| Virtual-host proxy backend unreachable | 502 | `Proxy error` |
| Source over its request rate (`rate-limit`) | 429 | `too many requests`, with a `Retry-After` header |
| `Host` that the redirect or an `edge` listener does not serve | 421 | `misdirected request: unknown host` |
| Service registry with no response writer | 500 | `registry: response writer not configured` |

Everything under `/api/v1` uses the `WebServiceResponse` envelope
(`sdk/go/wire/restwire`, written by `pkg/webservice/v1/response`); that
contract belongs to the services, not to this document.

## 6. Configuration

The schema is `pkg/webservice/v1.Config`. It is bound to **two** platform keys
(`pkg/app/app.go`):

| Platform key | Field | Note |
|---|---|---|
| `webservices` | `App.WebServices []*v1.Config` | The plural form. Multiple named servers |
| `webservice` | `App.WebServiceConfig *v1.Config` | Singular fallback; copied into `WebServices` when the plural list is empty |

`App.PrimaryWebService()` prefers the singular and falls back to
`WebServices[0]`.

| Key (per entry) | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | — | Identifies the entry |
| `home` | path | `public_html` | Holds the API documentation (`<home>/swagger`) and the directories of the virtual hosts. Nothing else in it is served, in either build |
| `index` | string | **empty** | Index filename of a virtual host that names none. The console and the documentation always start from `index.html`. Every shipped config sets `index.html`; the built-in `DefaultConfig` does not |
| `bind-host` | string | **empty** (every interface) | Address the HTTP, HTTPS and HTTP/3 listeners bind. An IP literal pins the address family (`tcp4`/`tcp6`, `udp4`/`udp6`); a hostname or empty leaves it to the resolver. Empty is deliberate: the webservice is the platform's intended external surface |
| `port` | int | `8080` | Plain HTTP: a redirect to `tls-port` when one is set, the router only on a loopback `bind-host` otherwise, `0` for none; follows `bind-host` |
| `tls-port` | int | `8443` | `0` disables HTTPS and HTTP/3; follows `bind-host` |
| `certificate` | `common.Identity` | `www.example.com`, 365 days, SANs `www.example.com` / `localhost` / `localhost.localdomain` / `127.0.0.1` | Server identity |
| `certificate.acme.cross-sign.directory` | URL | — | Enables `TLSConfigWithXSigner`; must parse as an FQDN |
| `key` | `common.KeyConfig` | per profile | `DefaultConfigRSA`: RSA-2048, SHA-256, PSS, `StoreTPM2`, platform policy. `DefaultConfigECDSA`: P-256, SHA-256, `StoreTPM2`. `DefaultConfigEd25519`: Ed25519, **software store**, platform policy. The platform uses the ECDSA profile when the file configures no web service. A YAML entry without `key` gets none, and startup refuses it with `app.ErrWebServiceKeyRequired` unless its certificate CN equals `tpm.idevid.cn` and the TPM IDevID is provisioned |
| `jwt.expiration` | int | `60` | **Minutes** (`time.Minute * Duration(Expiration)`) |
| `jwt.issuer` | string | — | |
| `jwt.platform-token.enabled` | bool | `false` | Broker platform-token validator |
| `jwt.platform-token.issuer` / `.jwks-url` | URL | — | Broker identity |
| `jwt.platform-token.audience` | string | `api://platform` | |
| `jwt.platform-token.allow-bearer` | bool | `false` | `false` ⇒ DPoP proof required |
| `jwt.platform-token.clock-skew-seconds` | int64 | `60` | DPoP `iat` tolerance |
| `jwt.platform-token.cache-ttl-seconds` | int64 | `3600` | JWKS cache |
| `jwt.platform-token.authz-mode` | `offline`\|`online`\|`hybrid` | `hybrid` | |
| `jwt.platform-token.introspection-url` | URL | — | Required for `online` / `hybrid` |
| `jwt.platform-token.introspection-client-id` / `-client-secret` / `-bearer-token` | string | — | RFC 7662 credentials |
| `jwt.platform-token.liveness-cache-ttl-seconds` | int | `15` | Hybrid positive cache |
| `webauthn.display-name` / `.id` / `.origins` | string / string / list | — | Relying-party parameters |
| `acme.enabled` / `.directory` / `.terms-of-service` / `.challenges` / `.external-account-required` | — | — | Per-webservice ACME server. `terms-of-service` is optional: the URL of the operator's own page |
| `acme.device-attest.allow-not-secure` | bool | `false` | Accepts a `device-attest-01` statement of a device that is not in a secure state. Needs `device-attest-01` in `acme.challenges` (`ErrAllowNotSecureWithoutDeviceAttest`) |
| `boot-deliver-window` | duration | `60s` | Time allowed from the TLS handshake to the quote verification of a boot delivery |
| `cors.allowed-origins` / `.allowed-methods` / `.allowed-headers` / `.allow-credentials` | lists / bool | — | Global CORS |
| `rewrite[].pattern` / `.target` | regexp / path | — | First match wins. Applies to the documentation and the console |
| `surface` | `full` \| `edge` \| `provisioning` | `full` | What the listener mounts. `edge`: virtual hosts, ACME when an ACME server exists, the TLS redirect; nothing else; unknown Host is 421. `provisioning`: `GET /api/v1/platform/devices/config` and the TLS redirect; nothing else, and no other surface mounts that route. Startup (`webservice.ValidateProvisioningSurface`, wrapped in `app.ErrWebServiceValidation`) refuses it unless `bind-host` is an IP literal inside the provisioning zone of the node's network plan, `tls-port` is set and `virtual-hosts` is empty. Any other value refuses to start |
| `max-header-bytes` | int | Go default (1 MiB); `65536` on `edge` and `provisioning` | Request header cap on both listeners |
| `read-timeout` / `write-timeout` / `idle-timeout` | duration | `5s` / `30s` / `120s` | Per-listener `http.Server` timeouts |
| `max-connections` | int | unlimited; `4096` on `edge` and `provisioning` | Concurrent TCP connections per listener (`netutil.LimitListener`; HTTP/3 over UDP is not counted) |
| `rate-limit.requests-per-second` / `.burst` | float / int | none; `50` / `100` on `edge` and `provisioning` | Per-source token bucket (`pkg/security/ratelimit`, idle buckets evicted after 5 min); `0` disables |
| `virtual-hosts[].hosts` | list | — | `Host` names this virtual host owns: exact, or `*.suffix` matching exactly one extra label. Virtual hosts match before every path route |
| `virtual-hosts[].home` | path | — | Directory of the site below the top-level `home`. Required unless the host is a proxy: empty, `.`, `swagger`, a directory below `swagger` and a path that leaves `home` refuse to start (`ErrVirtualHostHome`) |
| `virtual-hosts[].index` | string | falls back to top-level `index` | |
| `virtual-hosts[].certificate` | `common.Identity` | — | Its common name is registered as a DNS A record at startup (`pkg/daemon/commands/serve.go`). TLS always uses the certificate of the entry |
| `virtual-hosts[].key` | `common.KeyConfig` | — | Parsed; nothing reads it |
| `virtual-hosts[].cors` | `CORSConfig` | — | Per-host CORS middleware |
| `virtual-hosts[].proxy.backends` | list | — | Turns the host into an **unauthenticated** reverse proxy |
| `virtual-hosts[].rewrite` | list | — | Per-host rewrite rules |

**No environment variable configures this server.** Configuration is the YAML file.

**`index` has no built-in default.** `DefaultConfig` sets `Home`, `Port`,
`TLSPort`, `JWT.Expiration` and `Certificate`, and leaves `Index` empty. Set it
here or on each virtual host that serves files; every shipped configuration does.

## 7. Persistence

**None in this feature.** The server holds no state beyond its compiled router
and the certificate reloader. The console is read from the binary; the
documentation and the files of virtual hosts are read from disk.

The one thing it *writes*: `createDefaultIndexFile` renders
`defaultIndexTemplate` (`<h1>Welcome to {{.VirtualHost}}</h1>`) into a missing
virtual-host directory. It never overwrites an existing file.

The ISO installer copies a console found on the media to
`/var/lib/trusted-platform/public_html` (`installWebUI`,
`pkg/installer/alpine.go`; `WebUIInstallPath` overrides the path), with
directories 755, files 644, owned by root. It writes a landing page when the
copy has no `index.html`, and skips the step when the media holds no console.
**The server does not serve that copy**, in either build.

## 8. Build

### 8.1 Embedded (single artifact)

```bash
make build WITH_WEBUI=1
```

`WITH_WEBUI=1` adds the `webui` build tag to `PLATFORMD_TAGS`, the tags of
`platformd`, and to no other program. It also runs `_web-embed-prepare`, which
checks that `pkg/webserver/embed/dist` (`WEB_EMBED_DIR`) holds an `index.html`.
Build the console in the trusted-platform-console repository and copy its output
there first; otherwise the target stops with
`ERROR: web console assets not present in pkg/webserver/embed/dist`, and a plain
`go build -tags webui` with the compiler's `dist/index.html: no matching files
found`. **`WITH_WEBUI` defaults to `0`.** `make build-no-web` is headless
whatever `WITH_WEBUI` is.

### 8.2 On the installation media

Only a `platformd` built with `webui` serves the console. A copy on the media
reaches the node's disk (§7) and is not served.

`platformctl iso create` still looks for a console, in this order
(`resolveWebUIPath`, `pkg/cli/commands/iso/iso_builder.go`):

1. the path given with `--webui`, a directory or a tarball; a missing path stops
   the build
2. `public_html.tar.gz` in the current directory
3. `public_html/` in the current directory, when it is not empty

With none of the three the ISO build stops, and the message names `--webui`.

### 8.3 Make targets

| Target | Does |
|---|---|
| `make build WITH_WEBUI=1` | Builds with the console embedded in `platformd` |
| `make test-webui` | Tests the `webui` build on a copy of the tree: with a stub console, and that it does not build without one |
| `make build-no-web` | Builds without the console |
| `make swagger` | Generates the OpenAPI document into `public_html/swagger`, which the server answers under `/swagger/` |
| `make swagger-ui` | Adds the Swagger UI files |
| `make webservice` | Builds `platformd` with debug symbols and runs `platformd --init serve --enable-mtls` |
| `make webservice-verify-tls` | Connects to `localhost:8443` with `openssl s_client`; needs `DOMAIN` |
| `make test-webservice`, `make test-webservice-jwt` | The signing-method tests of `pkg/webservice/v1/jwt` |
| `make integration-test-webservice` | Runs `pkg/webservice/v1/test` in a privileged container; `make test-tagged` runs it without one |
| `make coverage-webservice` | Tests `pkg/webservice/...` and writes `webservice.out` and `webservice.html` to `COVERAGE_DIR` |

## 9. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Go unit | `pkg/webserver/embed/*_test.go` | The build-tag switch |
| Go unit | `pkg/webservice/*_test.go` | The bind address, the plaintext redirect, canonical hosts, the three surfaces, the provisioning refusals, client certificates and caller anchors, load balancing, the mTLS helpers, the documentation (`documentation_test.go`), the files and homes of virtual hosts (`static_test.go`), and the `__placeholder__` walk on disk (`placeholder_fallback_test.go`) |
| Go unit, `webui` | `pkg/webservice/console_test.go` | The console is served from the binary alone; its fallbacks |
| Go unit, `!webui` | `pkg/webservice/console_headless_test.go` | A console path answers as an unknown path |
| Go unit | `pkg/arch/webui_tag_test.go` | The tag reaches `platformd` alone and selects the console files and no other |
| Go unit | `pkg/webservice/v1/*_test.go` | Route existence against `testdata/*.golden`, route authorization (`router_authz_test.go`), the handler and service registries, capabilities, the key cache |
| Go unit | `pkg/webservice/v1/middleware/**` | CORS, mTLS, IAM auth/authz/session/JWT/platform-token, tenant context |
| Go unit | `pkg/webservice/v1/jwt/*_test.go` | Token issue, refresh, signing method, expiry |

The tests of the console are in the trusted-platform-console repository.

## 10. Observability

Server logs, through `pkg/logging`:

| Level | Event |
|---|---|
| Info | `Listening for incoming HTTP (HTTP/1.1, HTTP/2) connections` (tcp) |
| Info | `Listening for incoming HTTPS (HTTP/1.1, HTTP/2) connections` (tcp) |
| Info | `Listening for incoming HTTP/3 connections` (udp) |
| Info | `Virtual hosts %v configured as reverse proxy` / `Virtual hosts %v mapped to directory %s with index %s` |
| Info | `Created default index file` |
| Info | `webservice TLS certificate reloaded on the live listener` |
| Info | `Proxy REST routes registered` |
| Warn | `virtual host with no hosts skipped` |
| Warn | `Non-SPA resource not found` / `... (embedded)` |
| Warn | `File not found`, `Embedded file not found`, `Index file already exists` |
| Warn | `Platform router is nil - /platform routes not registered ...` |
| Debug | `Incoming request` — remote address, method, path |
| Debug | `Documentation file not served`, `Serving embedded file`, `Serving static file`, `Serving directory index file`, `Rewrite applied`, `Fallback to SPA index file` / `... (embedded)`, `Serving SPA index file`, `Proxying request to backend`, `Serving Next dynamic-route placeholder` / `... (embedded)` |
| Error | `invalid rewrite pattern`, `failed to stat embedded file`, `Proxy error: …` |

**Per-request Debug logging includes the full path** — enable `debug` only
where that is acceptable.

`debugRoutes()` (behind the `debug` flag) walks the router and logs each
route's path template, path regexp, query templates and methods.

**There are no metrics and no audit records in this feature.** Two routes report
its state: `GET /api/v1/platform/service-registry`, which needs no credential and
reports only which services are configured and never a configuration value, and
`GET /api/v1/capabilities`, which lists every route with whether it is enabled
and needs an authenticated caller. `debugRoutes()` logs the routes under the
`debug` flag.

---

## REST router layer (`/api/v1`)

How the `pkg/webservice/v1` REST routers are wired, gated and added.

This section describes how the platformd REST surface is wired together,
the conventions every router follows, and how to add a new service.

### Overview

```
WebUI (sdk/javascript)  ─────►  /api/v1/<service>/<path>
                                          │
                                          ▼
              pkg/webservice/v1/router.go (mounts /api/v1 subrouter)
                                          │
                                          ▼
              pkg/webservice/v1/rest/<service>/router.go
                                          │
                                          ▼
              pkg/webservice/v1/rest/<service>/handlers.go
                                          │
                                          ▼
                  platformv1.<X>ServiceServer  (in-process gRPC impl
                                                supplied by daemon.New())
```

The REST handlers never reach into `pkg/<service>` directly — they speak
to the gRPC server interface (`platformv1.XServiceServer`) supplied by the
daemon. This is the same surface that `sdk/go/services/<x>` consumes via
`embedded.Adapter`, so the REST layer and the SDK clients share one
contract: protobuf request/response messages, decoded from JSON with
`protojson`.

### Mounted Routes

The full list of method and path pairs is generated from the built router:
`pkg/webservice/v1/testdata/routes.golden`. This table groups them.

| Service | Base path | Backing gRPC server | Gate |
|---|---|---|---|
| ACME | `/api/v1/acme` | `trustedca.ACMERestServicer` | public — ACME account keys / EAB |
| Images (curated) | `/api/v1/compute/images` | `grpcapi.RegistryService` | `admin`; the `/v2` OCI surface at the host root admits a machine caller under the caller-admission policy, or an `admin` operator |
| Attestation | `/api/v1/attestation` | `platformv1.AttestationServiceServer` | `admin`; `/attestation/{host,quote,clock}` also admit a machine caller that the node's caller-admission policy accepts |
| BMC | `/api/v1/bmc` | the daemon's BMC REST handler | `admin`, the system tenant, then each route's `bmc:` scope |
| CA | `/api/v1/ca` | `trustedca.CACertificateAuthority` | split — see below |
| Cache, scheduler, messaging, object storage | `/api/v1/{cache,scheduler,messaging,object-storage}` | the daemon's application service servers | `admin`, then each route's scope |
| Compute | `/api/v1/compute` | `platformv1.ComputeServiceServer` | `admin` |
| Devices | `/api/v1/platform/devices`, `/api/v1/device/*` | `device.DeviceService` + `DeviceProfileService` | `admin` for device management and the provisioning session views; `/device/{profile,activate,heartbeat}` verify mTLS instead, and `/provisioning/{config,config/nonce,sign}` authenticate by EAB (+EK) |
| DNS | `/api/v1/dns` | `dns.DNSService` | `admin` |
| EAB | `/api/v1/eab` | `platformv1.EABServiceServer` | `admin` |
| Gateway | `/api/v1/gateway` | `platformv1.GatewayServiceServer` | `admin` for the operator half; `/gateway/{telemetry,desired-config/{id},vpn-leases/**}` authenticate by verified mTLS client certificate instead |
| IAM | `/api/v1/iam` | `restiam.IAMClient` | `admin` (+ tenant guards) |
| IDevID | `/api/v1/idevid` | `platformv1.IDevIDServiceServer` | `admin` |
| Invitations | `/api/v1/invitations` | `platformv1.InvitationServiceServer` | `admin`; `/invitations/{accept,token/{token}}` stay open — the invitation token is the credential |
| KMS | `/api/v1/kms` | `proto.KeyManagementClient` | `admin` |
| NTP | `/api/v1/ntp` | `platformv1.NTPServiceServer` | `admin`; `503` when no NTP service is configured |
| Overlay | `/api/v1/overlay` | `platformv1.OverlayServiceServer` | `admin` |
| Platform | `/api/v1/platform` | `platform.ServicesManager` | `admin`; `/platform/service-registry` stays public |
| Proxy | `/api/v1/proxy` | `platformv1.ProxyServiceServer` | `admin`, the system tenant, then each route's `proxy:` scope |
| PXE | `/api/v1/pxe` | `platformv1.PXEServiceServer` | `admin`; `POST /pxe/webhook/complete` is registered only when `pxe.ServiceConfig.WebhookEnabled` is true (default false, so 404) and then sits off the gate and admits only a report whose `X-PXE-Webhook-Signature` is the HMAC-SHA256 of the body under `pxe.ServiceConfig.WebhookSecret` and that arrives over a verified mTLS device client certificate whose SHA-256 is the IDevID fingerprint recorded for the reported MAC's device; see [`docs/ipxe/api.md`](../ipxe/api.md) §4 |
| SDN | `/api/v1/sdn` | `platformv1.SDNServiceServer` | `admin` |
| Switches | `/api/v1/switches` | `device.SwitchServiceProvider` | `admin` |
| Tenants | `/api/v1/tenants` | `platformv1.TenantServiceServer` | `admin`, plus a within-tenant boundary: `/{id}/**` requires the caller's own tenant **or** the system tenant; list/create/sync are system-tenant only; by-name resolves the caller's own tenant's name, or any name for the system tenant |
| TPM | `/api/v1/tpm` | `platformv1.TPMServiceServer` | `admin` |
| VPN | `/api/v1/vpn` | `platformv1.VPNServiceServer` | `admin`, then `vpn:read`, `vpn:write` or `vpn:admin` |
| vTPM | `/api/v1/vtpm` | `vtpm.VTPMService` | `admin` |
| Capabilities | `/api/v1/capabilities` | — | any authenticated caller |
| System | `/api/v1/{status,pubkey,certificate}` | — | open |
| System | `/api/v1/config`, `/api/v1/events/{page}` | — | any authenticated caller |
| Login | `/api/v1/login`, `/api/v1/login/refresh` | — | open — the request carries the credential |
| WebAuthn | `/api/v1/webauthn` | — | open — the ceremony is the credential |
| Admin claim | `/api/v1/admin/claim` | — | open — the caller proves possession of the first administrator's certificate |
| Placeholders | `/api/v1/quicbaas/{storage/buckets,kv,timeseries/metrics,vector/collections,vector/namespaces,backup/snapshots,backups}`, `/api/v1/users/{id}/factors` | none | `admin` |

**The placeholder routes store nothing.** `GET` returns an empty list, `POST`
returns the request body with `created_at` added, and `DELETE` returns
`{"deleted": true}`. They are `quicbaasStubRoutes` in
`pkg/webservice/v1/router.go`.

A router registers its routes only when the backing service is non-nil.
Daemon configurations that omit a service simply leave the route absent;
clients receive the standard `404` envelope (`message: "the requested API
endpoint does not exist"`) instead of a misleading `501`.

### Where SDK route claims are served

The Go SDK's REST adapter has one route table
(`sdk/go/transport/rest.RouteClaims()`) for both servers on `/api/v1`: this
router and the daemon REST server, `pkg/api/daemon.RESTServer`. These
prefixes are served by the daemon alone; this router mounts nothing under
them:

| Prefix | Daemon setter |
|---|---|
| `/api/v1/ceremony` | `SetCeremonyService` |
| `/api/v1/cluster` | `SetClusterService` |
| `/api/v1/fido2` | `SetFIDO2Service` |
| `/api/v1/luks` | `SetLUKSService` |
| `/api/v1/piv` | `SetPIVService` |
| `/api/v1/services` | `registerRoutes` |
| `/api/v1/version` | `registerRoutes` |
| `/api/v1/sdn/gateway/{lb,nat64,overlay,perf}` | `SetGatewayIPAMService` (this router serves `/api/v1/sdn/gateway/ipam`) |
| `/api/v1/kms/{batch-encrypt,batch-decrypt,rewrap}`, `/api/v1/kms/keys/{id}/export` | `SetKMSHandlers` (this router serves the rest of `/api/v1/kms`) |

The list is `DaemonOnlyPrefixes` in `pkg/testutil/routeclaims.go`; a
placeholder segment in an entry matches any one path segment. Two tests
check every claim against a built table:

- `TestSDKRouteClaims_ResolveAgainstBuiltRoutes` (`pkg/webservice/v1/route_coverage_test.go`) checks
  every claim outside those prefixes against this router, and
  `TestDaemonOnlyPrefixes_ThisRouterServesNone` fails if this router mounts
  a route under one of them.
- `TestDaemonRESTRouteClaims_ResolveAgainstBuiltRoutes`
  (`pkg/api/daemon/rest_route_claims_test.go`) checks every claim under a
  prefix the daemon serves against the daemon's table, and requires the
  matched route to have the claim's own shape. Prefixes both servers serve
  differ in places — IDevID under `/tpm/idevid`, KMS keys in the body, CA
  revoke as `POST .../revoke`. Each such claim sits in that test's
  `daemonDivergentClaims` ledger with its reason until the choice of server
  is made.

### Authorization

**Scope: this section describes the `pkg/webservice/v1` router.**
`pkg/api/daemon.RESTServer` is a separate server on the same `/api/v1`
prefix, with its own handlers in `pkg/api/rest/` and its own authentication: a
platform token or an mTLS client certificate, checked against the route's scope.
Nothing here applies to it; see [`docs/daemon/api.md`](../daemon/api.md) §5.

A router does not mount its own authentication. `pkg/webservice/v1/router.go`
registers it on either the ungated `/api/v1` subrouter or on a **protected
group** obtained from `v1Router.gated(roles...)` (`authz.go`), which is a
matcher-less mux subrouter carrying two middlewares: `middleware.Authenticator`
over the configured inbound seam, then `iam.SessionGuard.RequireRoles`. Groups
are memoised per role set, and a router still registers its own `basePath`
underneath, so nothing about path matching or registration order changes.

Passing the gated group is the whole of the wiring:

```go
r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
```

**The default is deny.** `TestRegisterRoutes_EveryRouteDeniesWithoutCredential`
(`pkg/webservice/v1/router_authz_test.go`) walks the finished route table,
issues a credential-free request against every registered route, and requires a
refusal from each one not named in `publicRoutes` — a map from route to the
reason it must stay open. A router mounted on the ungated parent by mistake
fails that test. `TestRegisterRoutes_EveryDeclaredOpenRouteIsActuallyOpen`
asserts the converse so the list cannot go stale, and `pendingRoutes` carries
the other routes the audit excuses, each with its reason: most authenticate the
caller in the handler, by EAB or by the ACME account key.

`/api/v1/ca` is the one split surface: `CARouter.RegisterRoutes` takes the
gated group and carries certificate issuance, revocation and the issued-
certificate inventory, while `CARouter.RegisterPublicRoutes` takes the ungated
router and carries the CA's own chain, the CRL and the trust-bootstrap fetch —
the endpoints whose callers cannot yet hold a credential. See
[`docs/auth/architecture.md`](../auth/architecture.md) §6c for the full
justification, route by route.

### Conventions

1. **basePath is relative** to `/api/v1`. The mux subrouter mounted by
   `pkg/webservice/webserver_v1.go` already carries the version prefix; routers MUST set
   `basePath = "/<service>"`. Embedding `/api/v1` inside a router's
   `basePath` produces a double prefix and silent 404s.
2. **Path variables are merged into the proto request** before the call
   so REST clients do not have to repeat the resource id in the body.
3. **JSON ↔ protobuf marshalling** uses
   `pkg/webservice/v1/rest/internal/protorest`:
   - `DecodeRequest(r, msg)` — body to proto, ignoring unknown fields
   - `WriteSuccess(w, r, writer, msg)` — proto to JSON in the standard
     `WebServiceResponse` envelope
   - `WriteError(w, r, writer, err)` — gRPC status code → HTTP status
4. **Path conflicts** between numeric and word-shaped ids are resolved
   with regex constraints (e.g. `{id:[0-9]+}` for integer-only routes).
5. **Nil-server safety** — a router registered without its backing
   server answers `503` with the `<service> service is not available`
   envelope instead of dispatching. Some routers check in an `ensure` /
   `ensure*` helper (`compute`, `dns`, `eab`, `idevid`, `invitation`, `kms`,
   `sdn`, `tenant`, `tpm`); others return `ErrServiceUnavailable` from the
   handler. `protorest.WriteError` maps `ErrServiceUnavailable` to `503`.

### Adding a new service

1. Define the `platformv1.XServiceServer` interface in
   `sdk/go/gen/<x>_grpc.pb.go` (proto buffers).
2. Implement the server in `pkg/api/daemon/<x>_grpc_service.go` and
   wire it into `daemon.New()` (store on the Daemon struct + add a
   public accessor).
3. Add an `XServiceServer` field to
   `pkg/webservice/v1/registry.go::RegistryParams` and
   `RestHandlerRegistry`. Implement the accessor on
   `*HandlerRegistry`.
4. Create `pkg/webservice/v1/rest/<x>/router.go` and `handlers.go`
   following the conventions above. Use protorest helpers — do NOT
   hand-roll JSON marshalling.
5. Wire the router into `pkg/webservice/v1/router.go::RegisterRoutes`
   with a nil-guard, registering it on `v1Router.gated(<roles>)` rather
   than on `v1Router.router`. A route that genuinely must answer callers
   with no credential goes in `publicRoutes` in
   `pkg/webservice/v1/router_authz_test.go` **with the reason** — the
   default-deny audit fails otherwise.
6. Plumb the daemon accessor into
   `pkg/daemon/commands/serve.go` so production deployments populate
   `RegistryParams.XServiceServer`.
7. Add a `router_test.go` next to the new router that:
   - Confirms every documented route resolves under
     `parent.PathPrefix("/api/v1").Subrouter()`.
   - Confirms a nil server triggers the
     `service is not available` envelope.
8. Add the console's concrete request to `webUIRoutes` in
   `pkg/webservice/v1/route_smoke_test.go` so the unit suite verifies the
   built router matches it.

### Error mapping

| gRPC code | HTTP status |
|---|---|
| `OK` | `200` |
| `InvalidArgument`, `OutOfRange` | `400` |
| `Unauthenticated` | `401` |
| `PermissionDenied` | `403` |
| `NotFound` | `404` |
| `AlreadyExists`, `Aborted`, `FailedPrecondition` | `409` |
| `ResourceExhausted` | `429` |
| `Unimplemented` | `501` |
| `Unavailable` | `503` |
| `DeadlineExceeded` | `504` |
| anything else | `500` |

---

## 11. Related

- [architecture.md](architecture.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/iam/`](../iam/) — WebAuthn, users, the middleware this server applies
- [`docs/registry/`](../registry/) — the `/v2` surface mounted at the root
- [`docs/daemon/api.md`](../daemon/api.md) — where the other five transports live
- [`docs/proxy/`](../proxy/) — the authenticating reverse proxy, not this one
