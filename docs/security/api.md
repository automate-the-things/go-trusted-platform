# Security Primitives and Policy Engine — API

> **Status: NORMATIVE** · Scope: `pkg/security/`, `pkg/policy/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. The engine and the libraries are not on any transport

There is no `PolicyService` on gRPC, no `/api/v1/policy/*` or
`/api/v1/security/*` route group, no QUIC opcode category, and no MCP tool for
the engine's policy management, rate limiting or input validation. One consumer has
its own API: the VPN posture policy (§3).

`pkg/policy/opa` is an **in-process library** consumed by
`pkg/sdn/gateway/proxysvc`, `pkg/sdn/gateway/services/vpn`, `pkg/sdn/policy` and
`pkg/policy/store`; `pkg/compute/container` has an evaluator that no component
constructs.
`pkg/security/ratelimit` is consumed in-process by `pkg/webservice` (per-source
listener limits) and the `POST /init` attempt budget; its state is not exposed
on any transport. `pkg/security/validation` has **no consumers at all**
([architecture.md](architecture.md) §3).

The transport model, the QUIC frame format, the status-byte vocabulary and the
platform-wide authorization catalogs are defined once in
[`docs/daemon/api.md`](../daemon/api.md).

---

## 2. Capabilities

| Capability | Embedded (Go) | Unix | gRPC | REST | QUIC | MCP |
|---|---|---|---|---|---|---|
| Initialize a policy engine | `opa.NewOPAEngine()` + `Initialize(ctx, *config.PolicyConfig)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Load a policy | `(*OPAEngine).LoadPolicy(ctx, name, content)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Unload a policy | `(*OPAEngine).UnloadPolicy(ctx, name)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| List policies | `(*OPAEngine).ListPolicies()` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Get one policy | `(*OPAEngine).GetPolicy(name)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Evaluate a policy | `(*OPAEngine).Evaluate(ctx, name, input)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Evaluate with external data | `(*OPAEngine).EvaluateWithData(ctx, name, input, data)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Rebuild the policy set from the module source, the directory and the embedded set | `(*OPAEngine).Refresh(ctx)`, `(*OPAEngine).Reload(ctx)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Engine statistics | `(*OPAEngine).Stats()` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Set the module source | `(*OPAEngine).SetModuleSource(src)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Read, save, delete or list a stored Rego module | `store.Service` `Get`, `Set`, `Delete`, `List`, `Modules` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Watch a policy directory | `opa.NewFileWatcher(dir)`, `opa.NewWatchedEngine(engine, dir)` | `MISSING` — local by nature | `MISSING` — local by nature | `MISSING` — local by nature | `MISSING` — local by nature | `MISSING` — local by nature |
| Evaluate a proxy route policy | `proxysvc.OPAEvaluator.Evaluate(ctx, policy, input)` | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only |
| Rate-limit a key | `ratelimit.Limiter.Allow` / `AllowN` / `Wait` / `WaitN` | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only |
| Reset rate-limit state | `ratelimit.Limiter.Reset` / `ResetAll` | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only |
| Rate-limiter statistics | `(*TokenBucketLimiter).Stats()`, `(*SlidingWindowLimiter).Stats()`, `.GetKeyStats(key)` | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only | `MISSING` — in-process only |
| Validate a value | `validation.Validator.Validate(value)` and the nine constructors | `MISSING` — no consumer | `MISSING` — no consumer | `MISSING` — no consumer | `MISSING` — no consumer | `MISSING` — no consumer |
| Sanitize a string / path / SQL identifier | `(*Sanitizer).SanitizeString`, `(*PathSanitizer).SanitizePath`, `(*SQLSanitizer).Escape*`, `StripHTML`, `SanitizePath`, `StripControl`, `StripNonPrintable`, `EscapeHTML`, `UnescapeHTML`, `NormalizeWhitespace`, `TruncateString`, `SafeFilename` | `MISSING` — no consumer | `MISSING` — no consumer | `MISSING` — no consumer | `MISSING` — no consumer | `MISSING` — no consumer |

The two forms of absence differ:

- **`MISSING — docs/13 G7`** on the policy-engine and policy-store rows: the
  operation exists and no transport re-exports it. An endpoint that loads Rego
  would be a write to the platform's admission rules
  ([architecture.md](architecture.md) §6).
- **`MISSING`** with a reason, on the other rows: the operation has a meaning
  only inside the process, or no consumer.

---

## 3. What *is* exposed, elsewhere

Other features have policy APIs of their own:

| Surface | Where |
|---|---|
| IAM ABAC policies — create, list, get, update, delete, validate, test | [`docs/iam/api.md`](../iam/api.md); REST `/api/v1/iam/tenants/{tenant}/policies*` |
| Attestation evidence verification | [`docs/attestation/`](../attestation/) |
| VPN posture policies (Rego evaluated by this engine) — list, get, set, delete | [`docs/vpn/api.md`](../vpn/api.md); REST `/api/v1/vpn/posture-policies*` |
| Proxy route configuration, including each route's `auth.opa-policy` name | [`docs/proxy/`](../proxy/) |
| Registry attestation status (`platformctl registry status --attestation`) | [`docs/registry/`](../registry/) |
| The transport authorization catalogs (`scp` enforcement) | [`docs/daemon/api.md`](../daemon/api.md) §5 |

The IAM policy routes are the go-qrdb RBAC/ABAC decision point re-exported
through this repository. They are **not** this engine.

---

## 4. Error mapping

The engine has no transport, so it has no status-code mapping. Errors surface
in-process:

| Failure | Surface |
|---|---|
| Engine not initialised / already initialised | `ErrEngineNotInitialized`, `ErrEngineAlreadyInitialized` |
| Build without the `opa` tag | `ErrOPANotBuilt` |
| Module source failed | `ErrModuleSourceFailed` |
| Missing or invalid policy directory | `ErrPolicyDirNotFound`, `ErrPolicyLoadFailed` |
| Unparsable or uncompilable policy | `ErrInvalidPolicy`, `ErrPolicyCompilationFailed` |
| Unknown policy | `ErrPolicyNotFound` |
| Nil input | `ErrInvalidInput` |
| Rego evaluation or store failure | `ErrEvaluationFailed` |
| Stored module: refused, unknown, or engine not in the build | `store.ErrInvalidModule`, `store.ErrModuleNotFound`, `store.ErrPolicyEngineUnavailable` |
| `NewOPAEvaluator` with OPA disabled | `proxysvc.ErrOPADisabled` |

At the proxy boundary these collapse to two deny reasons: **`opa_denied`** for
a false decision and **`opa_error`** for an evaluation error. Both deny. Neither
detail reaches the client — violations are logged server-side only.

The full typed-error inventory is in [engineering.md](engineering.md) §4.

---

## 5. Versioning and deprecation

The engine has no wire format to version. Two things to know:

- `PolicyBundle.Version` is a declared field that nothing populates.
- `config.PolicyEngineRego` (`"rego"`) is an accepted `engine` value with **no
  implementation**. `OPAEngine` is the only engine; nothing dispatches on
  `Engine`.

---

## 6. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports and the authorization catalogs
- [`docs/iam/api.md`](../iam/api.md) — the access-policy API
- [`docs/proxy/`](../proxy/) — the proxy consumer of this engine
