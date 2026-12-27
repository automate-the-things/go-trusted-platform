# Configuration Secret Resolution — API

> **Status: NORMATIVE** · Scope: `pkg/config/secrets/`, `pkg/bootstrap/`, `pkg/app/secrets*.go` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. This feature has no remote API

Secret resolution is a **bootstrap-internal** operation. It runs once inside
`platformd`, before services start, against the process's own in-memory
configuration struct. There is no `SecretResolutionService` on gRPC, no
`/api/v1/secrets/*` route group, no QUIC opcode, and no MCP tool.

Two reasons, both deliberate:

1. **The operand is this process's config.** A remote caller has nothing
   meaningful to point it at.
2. **The output is plaintext credentials.** An endpoint that resolves an
   arbitrary URI and returns the result is an oracle. The one place that shape
   exists — `platformctl bootstrap secrets resolve` — is local, masks by
   default, and can only resolve `env://` ([cli.md](cli.md) §6).

The **secret store** the `kms://` scheme reads does have a full API. It is
go-quicbaas's, re-exported by this repository as the KMS surface, and documented
in [`docs/kms/api.md`](../kms/api.md) — not here.

---

## 2. Capabilities

| Capability | Embedded (Go) | Unix | gRPC | REST | QUIC | MCP |
|---|---|---|---|---|---|---|
| Build a resolver registry | `App.SetupSecretResolvers(ctx, *SecretsConfig)` | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design |
| Resolve all secret URIs in the running config | `App.ProcessSecrets(ctx, *SecretsConfig)` | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design |
| Resolve a single URI | `registry.Resolve` / a resolver's `Resolve(ctx, raw)` | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design |
| Classify a string as a secret URI | `bootstrap.IsSecretURI(s)` | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design |
| Expand a short `kms://` path | `bootstrap.ExpandShortKMSPath(path, tenantID, nodeID)` | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design |
| Back up / rewrite / restore a config file | `bootstrap.ConfigWriter` (`Backup`, `UpdateSecretReferences`, `DryRun`, `Restore`) | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design |
| Rewrite config references to `kms://` (`secrets migrate`) | `MISSING` — CLI only | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design |
| Report secret-resolution status for a config file | `MISSING` — CLI only; seam, [SPEC](../SPEC.md#interfaces) | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design | `MISSING` — by design |
| **Store / fetch / rotate a secret** | not this feature | not this feature | not this feature | not this feature | not this feature | not this feature |

**`MISSING` — by design** is not an open gap. Exposing config-secret
resolution over a transport would create a credential oracle; the absence is the
control. There is no status service either: reporting resolution status stays
the local `secrets status` command.

The other rows are by design for these reasons:

- **Classify a string, expand a short `kms://` path:** computable client-side.
  Both are pure functions of their arguments, so a client computes them itself
  and a round trip adds nothing.
- **Back up / rewrite / restore a config file:** §1, reason 1. The operand is
  this process's config.
- **Migrate:** its one remote step, `kmsClient.EncryptDomain`, is the KMS
  Encrypt capability ([`docs/kms/api.md`](../kms/api.md)). It encrypts each value
  and stores nothing; the rest is local file work ([cli.md](cli.md) §5).
- **Report status:** a seam, not a transport gap. `secrets status` needs a
  per-field resolution outcome from the go-quicbaas `sdk/go/secret` processor,
  which reports only a count, path lists and errors; the interface row is in
  [`docs/SPEC.md`](../SPEC.md#interfaces).

Resolving a single URI is that oracle in its plainest form (§1, reason 2), so
it has no transport. A remote client that needs a `kms://` value reads it from
the secret store (**not this feature**, below) under that store's own
authorization: a `secrets:*` scope on gRPC and MCP, the `admin` role in the system
tenant on the web service's REST API.

**not this feature**: the secret store's CRUD lives on the KMS surface
([`docs/kms/api.md`](../kms/api.md)) and on the platform-wide QUIC
`OpSecretsCategory` (`0xCE`) documented in
[`docs/daemon/api.md`](../daemon/api.md) §4. Its MCP `secret_*` tools and
the `secrets:*` scope each requires are listed in
[`docs/kms/api.md`](../kms/api.md) §4 and §6.

---

## 3. The SPI, for implementers

The one interface a new secret source must satisfy. It is a **go-quicbaas
type** (`go-quicbaas/sdk/go/secret`), not ours:

```go
type SecretResolver interface {
    Scheme() string
    CanResolve(raw string) bool
    Resolve(ctx context.Context, raw string) (*SecretValue, error)
}
```

Contract for an implementation in this repository:

| Requirement | Why |
|---|---|
| `Scheme()` names the scheme | For identification only: `idevid`, `file` and the `kms` stub return the bare name, `dynamic://` and `xkms://` include the separator. The registry dispatches to the first resolver whose `CanResolve` is true |
| `CanResolve` is case-insensitive and returns `false` for `""` | Config values arrive with whatever casing the operator typed |
| `Resolve` checks `ctx` before doing work | Config walks can be long; callers abort them |
| `Resolve` returns a typed error, never a partial value | The processor is fail-closed and needs a definite outcome |
| `Resolve` returns `quicbaassecret.NewSecretValue(uri, data, quicbaassecret.StrategyLiteral)` | The strategy every local resolver reports |
| Safe for concurrent use | The walk may parallelise |
| A compile-time assertion `var _ quicbaassecret.SecretResolver = (*T)(nil)` | Catches signature drift at build time |
| Never log the resolved value | Log the URI, the path, and the byte length |

Register it in `App.SetupSecretResolvers` behind a `SecretsConfig` flag, and
**skip registration with a warning when its dependency is absent** — never
register a resolver that silently returns nothing. The warning matters: the walk
does not recognise a scheme that no registered resolver claims, so its URIs stay
in the config unresolved.

---

## 4. Recognised schemes

`bootstrap.IsSecretURI` accepts all nine (`idevid://` only in the `://` form).

| Scheme | Resolver | Owner |
|---|---|---|
| `kms://` | go-quicbaas registry, or `kmsNotAvailableResolver` (fail-closed stub) in standalone mode | go-quicbaas / this repo |
| `remote-kms://` | go-quicbaas registry — **built with no remote client, so every URI fails** | go-quicbaas |
| `env://` | **None in `platformd`.** Only the `platformctl bootstrap secrets` verbs read it ([cli.md](cli.md) §6) | this repo |
| `idevid://`, `idevid:` | `secrets.IDevIDResolver` | this repo |
| `file://` | `secrets.FileResolver` | this repo |
| `dynamic://` | `app.DynamicSecretsResolver` | this repo |
| `xkms://` | `app.XKMSSecretsResolver` — **cannot resolve**, see [architecture.md](architecture.md) §7 | this repo |
| `autogen://` | **None.** The constant exists and `bootstrap.IsSecretURI` accepts it | this repo |
| `credential://` | go-quicbaas registry | go-quicbaas |

---

## 5. Error mapping

Because there is no transport, there is no status-code mapping. Resolution
errors surface as **startup failure**:

| Failure | Surface |
|---|---|
| nil `SecretsConfig` | `ErrNilSecretsConfig` from `SetupSecretResolvers` / `ProcessSecrets` |
| Registry assembly failed | `ErrSetupSecretResolvers{Cause}` |
| A URI its resolver cannot resolve (fail-closed) | `ErrProcessSecrets{Cause}`, plus a populated `*ProcessResult` |
| `kms://` with no reachable secrets service | `ErrSecretsServiceNotAvailableButKMSRequired{URICount}` |
| Startup, from `pkg/app/app.go` | `WrappedError{Msg: "bootstrap secret resolution", Err: ...}`, or a `MessageError` naming the failed-field count |

The full typed-error inventory is in [engineering.md](engineering.md) §8.

---

## 6. Versioning and deprecation

There is no wire format to version and nothing is deprecated.

---

## 7. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/kms/api.md`](../kms/api.md) — the secret store's actual API
- [`docs/daemon/api.md`](../daemon/api.md) — transports and the `0xCE` secrets category
