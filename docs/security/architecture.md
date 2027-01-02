# Security Primitives and Policy Engine — Architecture

> **Status: NORMATIVE** · Scope: `pkg/security/`, `pkg/policy/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. This is a cross-cutting section, scoped honestly

`docs/security/` is not one feature. It covers two unrelated package trees that
are the platform's *local* security machinery, as opposed to the
security capabilities re-exported from the stack:

| Tree | What is there | Used by |
|---|---|---|
| `pkg/security/ratelimit/` | Two rate limiters — token bucket and sliding window — behind one `Limiter` interface | The webservice listeners and the `POST /init` attempt budget (§3) |
| `pkg/security/validation/` | Input validators and sanitizers — string, numeric, email, URL, IP, CIDR, UUID, XSS, SQL injection, path traversal | Nothing: no non-test code imports it (§3) |
| `pkg/policy/opa/` | An embedded Open Policy Agent engine with eleven built-in Rego policies and a file watcher | The edge proxy, the VPN posture check and the SDN port decider (§4) |
| `pkg/policy/store/` | The datastore holding Rego modules that load over the built-in ones | `platformd`'s SDN port decider |

**Where the platform's security actually happens is mostly elsewhere**, and this
document links rather than duplicates:

| Concern | Folder |
|---|---|
| Certificate and token authentication | [`docs/auth/`](../auth/) |
| Identity, RBAC, ABAC policies, the single decision point | [`docs/iam/`](../iam/) |
| Keys, DEKs, crypto operations | [`docs/kms/`](../kms/) |
| Certificate issuance and revocation | [`docs/ca/`](../ca/) |
| Attestation evidence and its policies | [`docs/attestation/`](../attestation/) |
| Edge-gateway authorization chain | [`docs/proxy/`](../proxy/) |
| SDN port authentication (the port state machine in `pkg/sdn/policy/`; its admission decision is the `sdn_port` policy below) | [`docs/sdn/`](../sdn/) |
| Config secret resolution | [`docs/secrets/`](../secrets/) |
| The transport authorization catalogs | [`docs/daemon/api.md`](../daemon/api.md) §5 |

Nothing in this folder makes an authentication or an identity decision.

---

## 2. `pkg/policy/opa` — the part that is load-bearing

### The problem

The platform admits ports and VPN clients and proxies requests on the strength
of evidence: a device certificate, a posture report, a client identity. Encoding
"which evidence is acceptable" as Go conditionals means every policy change is a
release.

### The shape chosen

**An embedded OPA engine with Rego policies, defaulting to deny.**

- Policies are **compiled into the binary** (`//go:embed policies/*.rego`) so a
  node with no policy directory still has working defaults.
- Policies held in the datastore **overlay** both: the policy store
  (`pkg/policy/store`) is the engine's `opa.ModuleSource`, and the engine
  builds a floor from the operator policy directory and the embedded set,
  then lays the stored modules over it by name. A stored module that leaves
  the set failing to compile is dropped and the floor's module of that name
  stays: the embedded set is the floor. `Refresh`
  rebuilds the whole set aside and swaps it only when it compiles.
- Every evaluation queries two rules in the policy's package: `allow` (the
  decision) and `violations` (the explanation).
- **When `allow` produces no result, the default action of the engine's
  configuration applies.** Only the value `allow` permits; an empty value or
  `deny` denies. Every engine the platform builds passes `deny` or leaves the
  value empty.

Eleven embedded policies:

| File / policy name | Rego package | Subject |
|---|---|---|
| `host.rego` | `attestation.host` | The Verifier's result on a host's evidence, and the lowest firmware version |
| `vm.rego` | `attestation.vm` | The Verifier's result on a VM's evidence, and the VM's identity; a VM is confidential only when `input.appraised_platform_class` is in `data.confidential_platform_classes`, never by its own statement ([`docs/tdx/architecture.md`](../tdx/architecture.md)) |
| `container.rego` | `attestation.container` | Container admission |
| `image.rego` | `attestation.image` | Image admission |
| `quote.rego` | `attestation.quote` | TPM quote acceptance |
| `proxy_authz.rego` | `proxy.authz` | Edge-proxy request evidence: a client zone that is not `quarantine`, and a route — not access |
| `vpn_posture.rego` | `vpn.posture` | Remote-access VPN client posture (Secure Boot, IMA, FDE, attestation verdict); a tenant may replace it through the posture-policy API ([`docs/vpn/engineering.md`](../vpn/engineering.md) §4) |
| `container_image_signature.rego` | `container.builtin.image_signature` | Container image signature evidence |
| `container_privileged.rego` | `container.builtin.privileged` | Privileged-container settings |
| `container_resource_limits.rego` | `container.builtin.resource_limits` | Container resource limits |
| `sdn_port.rego` | `sdn.port` | SDN port admission from a device certificate's tenant and zone: an undeclared zone is placed in quarantine; a profile's admission zone must be declared and admissible (`pkg/sdn/policy.OPAPortDecider`) |

Three of the eleven have a caller: `proxy_authz` (when a proxy route names it),
`vpn_posture` and `sdn_port`. The `host`, `vm`, `container`, `image` and
`quote` policies ship with the engine and no component evaluates them. The
three `container.builtin.*` policies are evaluated by
`pkg/compute/container.NewContainerPolicyEvaluator`, which no component
constructs.

**No embedded policy holds or reads a reference value.** go-xkms's Verifier
holds the reference values and compares register, launch and runtime
measurements with them. `host` and `vm` take its result as
`input.verifier_result` and allow only when its `verified` field is the boolean
`true`; without a result they refuse. They ignore measurements in the input and
values in the data to compare them with. The engine cannot tell who wrote the
result: a caller must hand over what the Verifier answered, never what the
subject sent. `pkg/arch/policy_modules_test.go` reads every embedded policy and
fails on one that names a measurement or a reference value, or writes out a
digest.

The SDN port decision is asked of `pkg/sdn/policy.PortDecider`, whose
`OPAPortDecider` evaluates `sdn_port` on this engine; the port state machine
and the flows it installs stay in Go. `platformd` builds the decider with the
policy store on its platform store as the source (`initSDNPolicy`), so a
stored `sdn_port` module is the decision; with no platform store it holds the
embedded set. A build without the `opa` tag has no engine: no port decider is
built, the SDN flow policy is not initialised, and no port is admitted.

**OPA answers evidence questions; it never answers access questions.** "May
this principal perform this action on this resource" is the IAM decision, made
by go-qrdb ABAC through the go-quicbaas PEP (`docs/iam/`). Rego decides whether
the evidence presented is acceptable: a client zone, an attestation outcome, an
auth method, a client's posture. That is why `proxy_authz` is given
no roles and a proxy route carries no role requirement — a route's permission is
its `required-scopes`.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Hard-code admission rules in Go** | Every policy change becomes a release, and the rules end up scattered across the packages that enforce them. Rego keeps them in one declarative place, reviewable as text. |
| **Run OPA as a sidecar** | An admission decision cannot depend on another process being up. The engine is in-process and its defaults are in the binary. |
| **Ship no default policies** | A node with an empty policy directory would then have nothing to evaluate. `//go:embed` guarantees a floor. |
| **Let the operator directory be additive only** | Then a broken default could not be replaced without a build. Same-name override is the escape hatch. |
| **Default to allow when a policy is silent** | An undefined `allow` rule is the commonest Rego mistake. `DefaultPolicyAction` is `deny`, and `proxysvc.NewOPAEvaluator` hard-codes `DefaultAction: "deny"` regardless of configuration. |
| **Fail open when the engine will not initialise** | `NewOPAEvaluator` returns initialisation errors so the proxy **fails closed at assembly time** rather than denying every request at runtime with an opaque error. |
| **Use this engine as the platform's token/RBAC decision point** | There is exactly one RBAC decision point in the portfolio, in go-qrdb. This engine does evidence policy — never `scp` claim authorization, and never an access decision. |
| **Keep SDN port admission as Go conditionals in `pkg/sdn/policy/`** | The admission decision is an evidence question (does this certificate's zone belong to the declared set?), so it is the `sdn_port` policy on this engine. The port state machine and the flows it installs stay in Go: Rego decides, `pkg/sdn/policy` enforces. |

---

## 3. `pkg/security` — `ratelimit` is wired, `validation` is not

### What they are

`pkg/security/ratelimit` and `pkg/security/validation` are two self-contained
libraries. `ratelimit` offers a `Limiter` interface
with `Allow` / `AllowN` / `Wait` / `WaitN` / `Reset` / `ResetAll` / `Close` and
two implementations. `validation` offers a `Validator` interface, a
`ValidationResult` accumulator, nine concrete validators, and three sanitizers.

### Where they are used

**`ratelimit` is used in two places**, both through
`TokenBucketLimiter`:

- `pkg/webservice` — every listener gets a per-source token bucket from its
  `rate-limit: {requests-per-second, burst}` block (`pkg/webservice/v1/config.go`,
  `RateLimitConfig`), applied by `rateLimitMiddleware` before any handler
  (`webserver_v1.go`). An edge listener with no `rate-limit` block gets
  `EdgeRateLimitBurst` / `EdgeRateLimitPerSecond` (`edge.go`). A zero
  or negative `requests-per-second` disables the limiter, and a listener that
  is not an edge listener and has no block is not limited.
- `pkg/api/daemon/initonly.go` builds the `POST /init` attempt budget
  (`newInitLimiter`) and hands it to `pkg/api/rest/init_handlers.go`
  (`InitHandlersConfig.InitLimiter`), which refuses an over-budget caller
  before the barrier is touched.

`SlidingWindowLimiter` has no production caller.

**`validation` is not wired into anything.** No non-test file imports
`go-trusted-platform/pkg/security/validation`; no handler sanitizes input with
it. Handlers validate their own input.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Lock-based token bucket** | Per-key limiting on a hot path with a global mutex serialises unrelated keys. The implementation uses per-key entries with atomics. |
| **A single limiter algorithm** | Token bucket smooths bursts against a rate; sliding window enforces a hard count per interval. Different endpoints want different shapes, so both exist behind one interface. |
| **Unbounded per-key state** | A per-key limiter keyed on client IP is a memory-growth bug. Both limiters carry `CleanupInterval` and `MaxIdleTime` and evict idle entries. |
| **Validate by panicking or by returning the first error** | `ValidationResult` accumulates errors so a form can be reported in one pass; `Validator` returns a single error for the simple case. Both exist deliberately. |
| **Allow-list-free path sanitization** | `PathSanitizerOptions` defaults to `AllowAbsolute: false`, `MaxDepth: 10`, `AllowDotFiles: false`, and a disallowed-extension list covering executables and scripts. Deny-by-shape, not by hope. |

---

## 4. Component boundaries

| Piece | Location | Owner |
|---|---|---|
| `Limiter` interface, `TokenBucketLimiter`, `SlidingWindowLimiter` | `pkg/security/ratelimit/` | this repo — token bucket used by `pkg/webservice` and the `/init` budget (§3) |
| `Validator`, `ValidationResult`, nine validators | `pkg/security/validation/validators.go` | this repo — **unused** |
| `Sanitizer`, `PathSanitizer`, `SQLSanitizer` | `pkg/security/validation/sanitize.go` | this repo — **unused** |
| `PolicyEngine` / `PolicyWatcher` interfaces, `OPAEngine`, `FileWatcher`, `WatchedEngine` | `pkg/policy/opa/` | this repo |
| Eleven embedded Rego policies | `pkg/policy/opa/policies/*.rego` | this repo |
| `Module`, `Service` — Rego modules in the datastore, the engine's `ModuleSource` | `pkg/policy/store/` | this repo |
| `PolicyConfig` (`engine`, `policy-dir`, `default-action`) | `pkg/config/attestation.go` | this repo |
| `OPAEvaluator`, `OPAConfig` — the proxy consumer | `pkg/sdn/gateway/proxysvc/opa.go` | this repo — [`docs/proxy/`](../proxy/) |
| `CompilePosturePolicy` — the VPN posture consumer, one isolated engine per tenant policy | `pkg/sdn/gateway/services/vpn/tenant_posture.go` | this repo — [`docs/vpn/`](../vpn/) |
| `OPAPortDecider` — the SDN port admission consumer | `pkg/sdn/policy/` | this repo — [`docs/sdn/`](../sdn/) |
| `NewContainerPolicyEvaluator` — container policy evaluation; no component constructs it | `pkg/compute/container/policy.go` | this repo |
| `proxy.PolicyEvaluator` — the seam that keeps `pkg/proxy` free of the OPA runtime | `pkg/proxy/policy.go` | this repo |
| **The OPA runtime** (`github.com/open-policy-agent/opa/v1`) | third party | **not this repo** |
| **The RBAC decision point** | go-qrdb, via go-quicbaas | **not this repo** — [`docs/iam/`](../iam/) |
| **SDN port authentication** | `pkg/sdn/policy/` — a state machine that asks `sdn_port` for the admission decision | this repo, **different feature** |
| **Attestation evidence collection and verification** | `pkg/attestation/` | this repo, **different feature** |

---

## 5. Data flow

### A proxied request evaluated against `proxy_authz`

1. `gatewayd` assembles a `proxysvc.OPAEvaluator` at startup:
   `opa.NewOPAEngine()` then `Initialize(ctx, &config.PolicyConfig{PolicyDir:
   cfg.PolicyDir, DefaultAction: "deny"})`.
   **Initialisation failures are returned**, so a missing policy directory or an
   unparsable policy stops assembly.
2. `Initialize` stats the directory, loads `*.rego` from it, loads the embedded
   set for names not already present, and compiles everything into one
   `ast.Compiler`.
3. A request arrives and has already been authenticated, and on the token path
   its `required-scopes` checked. `pkg/proxy`'s auth chain reads the route's
   `auth.opa-policy` name; an empty name means no policy check. The input
   document carries the client's id, zone, device id, attestation outcome and
   auth method — no roles (`docs/proxy/engineering.md` §6).
4. `OPAEvaluator.Evaluate(ctx, policy, input)` calls
   `OPAEngine.Evaluate`, which builds two queries from the policy's package
   path — `data.<pkg>.allow` and `data.<pkg>.violations` — and evaluates both
   against the input document.
5. The result is projected onto the chain's `(allowed, violations, error)`
   contract. **The chain fails closed**: a false decision denies with
   `"opa_denied"`, an evaluation error denies with `"opa_error"`.
6. Violations are logged server-side, **never returned to the
   client**.

### Policy reload

`FileWatcher` (fsnotify) watches a directory, debounces changes, and invokes an
`OnPolicyChange(name, content, deleted)` callback. `WatchedEngine` pairs an
`OPAEngine` with a watcher. `OPAEngine.Reload(ctx)` is `Refresh`: it reads the
module source, the directory and the embedded set again and swaps the new set
in when it compiles.

**No component uses the watcher or calls `Reload` or `Refresh`.**
`proxysvc.OPAEvaluator` loads its policies once, at startup: changing a policy
file on a running gateway has no effect until restart. `platformd` reads the
stored modules once, when it builds the port decider. A tenant's VPN posture
policy is the exception: it is compiled into a new engine each time the gateway
receives it (`CompilePosturePolicy`).

### What is persisted

The modules of `pkg/policy/store`, in the platform store. Everything else is
in the binary, on disk or in memory: each evaluation has an `inmem.New()` data
store of its own, and the engine's statistics are in-process atomics.

---

## 6. Trust boundaries

1. **The policy directory is a trust boundary.** Anything in it that parses as
   Rego is compiled and can override an embedded policy of the same name.
   **Write access to that directory is equivalent to write access to the
   gateway's request policy.** Keep it writable by root only.
   `PolicyBundle.Checksum` identifies a loaded module; it is not a
   verification.

2. **Default deny.** `proxysvc.NewOPAEvaluator` hard-codes
   `DefaultAction: "deny"`; the VPN, SDN port and policy-store engines leave the
   value empty, which also denies. A policy whose `allow` rule is undefined
   denies. `attestation.policy.default-action` reaches none of these engines
   ([engineering.md](engineering.md) §5).

3. **Fail closed at assembly, not at request time.** `NewOPAEvaluator` returns
   initialisation errors, so a gateway with a broken policy does not start.

4. **`Evaluate` errors are not decisions.** A nil input, an unknown policy name,
   an uninitialised engine or a Rego evaluation failure returns
   `(nil, error)` — never `(allowed=false, nil)`. Callers must treat an error as
   a denial; `pkg/proxy` does.

5. **The `violations` query is best-effort.** Its error is discarded
   (`if err == nil && ...`); an evaluation that fails to produce violations
   still returns the `allow` decision. Absence of violations does not mean
   absence of a problem.

6. **`EvaluateWithData` binds the caller's data to that evaluation.** Each key
   becomes a storage path (`/key`) in an `inmem` store made for the call and
   dropped with it. A concurrent or later evaluation never reads it, so a caller
   passes its data on every call. Apart from `Evaluate`, which passes no data, no
   component calls `EvaluateWithData`.

7. **The engine is not an access decision point.** It decides whether evidence is
   acceptable: a proxied request's client zone, a VPN client's
   posture, a port's certificate zone. Access is the IAM decision.
   `scp` claim enforcement is the interceptors' job
   ([`docs/daemon/api.md`](../daemon/api.md) §5).

8. **`pkg/security/validation` protects nothing**, because nothing calls it. Do
   not cite it as the reason an input is safe.

9. **`SQLSanitizer` is escaping, not parameterisation.** `EscapeString`,
   `EscapeIdentifier` and `ValidateIdentifier` exist; escaping is strictly worse
   than a bound parameter and should be the last resort, not the pattern.

10. **Daemon key custody: the server key never leaves the keystore.** The
   daemon's mTLS server key is generated and held in the platform CA keystore.
   The listeners present it through a `crypto.Signer`.
   - **No admin key is written.** The operator's only admin credential is the
     one-shot `/init` reply ([`docs/bootstrap/cli.md`](../bootstrap/cli.md)
     §1a). Only an `integration`-tagged test build writes a
     `client-bundle.pem` for the devcontainer harness.
   - The CA bundle in `<platform-dir>/tls` is public.
   - The QEMU migration tls-creds directory is a second on-disk key. QEMU reads
     its credentials from files, so that key is not a daemon key.

   Detail: [`docs/daemon/architecture.md`](../daemon/architecture.md) §Daemon
   TLS identity and key custody.

11. **The overlay IPsec key never leaves the PKCS#11 module.** charon
    (`trusted-platform-strongswan`) authenticates IKEv2 with a P-256 key held
    behind the go-xkms module and signs through `p11-kit-client.so`; no key
    file exists on the node. The boundaries around it:
    - *The VICI socket* (`/run/charon.vici`) is mode 0600 owned by the
      account platformd runs as (root on installer-built nodes, the `charon`
      service's default). Whoever can write to it can install SAs and
      policies; the `charon` service re-owns it after every (re)start and
      refuses to start without that account, and platformd refuses a socket
      its uid does not own.
    - *The p11-kit socket* (`/run/p11-kit/xkms.sock`) is mode 0660, group
      `strongswan`. A member can sign with the IKE key.
    - *charon runs as `strongswan`* with `CAP_NET_ADMIN` only. It loads its
      plugins, the PKCS#11 provider among them, before dropping root.
    - *Fail closed.* charon `need`s the module host, so it never runs without
      its key store. The connections are transport mode with public-key
      authentication on both ends, and kernel block policies
      (`pkg/sdn/ipsec.BlockPolicy`) sit below charon's, so tunnel traffic with
      no established SA is dropped.
    - *The p11-kit version is pinned at 0.26 or newer.* A 0.26 client against
      an older server silently corrupts `CKA_ID` and labels, so the apk
      dependencies, the module-host build and the service start refuse an older
      server. See [`docs/sdn/engineering.md`](../sdn/engineering.md) §9.2 and
      §9.6.

12. **The host packet filter is derived, not authored.** `pkg/sdn/gateway/services/hostfw`
    renders `inet tp_host` (input policy drop) from the daemons' listener
    inventory plus declared peers and tunnels — see
    [`docs/gateway/architecture.md`](../gateway/architecture.md) §The host packet
    filter. A listener nobody declared is unreachable; the filter is the only
    control in front of host-addressed traffic, which OVS cannot see.

---

## 7. What this section deliberately does not do

- **It does not authenticate anyone.** [`docs/auth/`](../auth/).
- **It does not decide RBAC.** There is one decision point and it is in
  go-qrdb. [`docs/iam/`](../iam/).
- **It does not collect or verify attestation evidence.** It evaluates evidence
  someone else collected. [`docs/attestation/`](../attestation/).
- **It does not run SDN port authentication.** The port state machine is in
  `pkg/sdn/policy/`; this engine only answers its admission question. [`docs/sdn/`](../sdn/).
- **It does not hot-reload policies.** The watcher exists and no component
  uses it (§5).
- **It does not expose any API of its own.** No REST route, no gRPC service, no QUIC
  opcode, no MCP tool, no CLI verb. [api.md](api.md), [cli.md](cli.md).
- **It does not sanitize anything**, because nothing imports
  `pkg/security/validation`. §3.

---

## 8. Related

- [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/proxy/`](../proxy/), [`docs/vpn/`](../vpn/) and [`docs/sdn/`](../sdn/) — the consumers of the OPA engine
- [`docs/attestation/`](../attestation/) — attestation evidence
- [`docs/auth/`](../auth/) · [`docs/iam/`](../iam/) — authentication and authorization
