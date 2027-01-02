# Barrier Engineering

> **Status: NORMATIVE** · Scope: `pkg/barrier/`, `pkg/app/barrier.go`, `pkg/app/node_seal.go`, `pkg/storage/quicbaas/seal.go`, `pkg/daemon/commands/serve_node_gate.go`, `pkg/daemon/commands/serve_barrier_gate.go`, `pkg/api/daemon/initonly.go`, `pkg/api/rest/init_handlers.go`, `pkg/api/daemon/barrier_grpc_service.go`, `pkg/cli/commands/barrier/` · Last verified: 2027-01-02
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · engineering (this file) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

## 1. Package map

| Path | Holds |
|---|---|
| `pkg/barrier/manager.go` | `Manager`: the SDK wrapper and its local state |
| `pkg/barrier/config.go` | `Config`, the seal-strategy constants, the ceremony types |
| `pkg/barrier/errors.go` | Sentinels, `ManagerError`, `ConfigError` |
| `pkg/app/barrier.go` | `App.Barrier()`, `initBarrier` |
| `pkg/storage/quicbaas/seal.go` | `Config.ResolveSeal`, the recorded strategy, `CompleteSealRecord`, the seal errors |
| `pkg/app/node_seal.go` | `NodeGate`, the TPM check, the start of the built-in node with the operator's secret |
| `pkg/daemon/commands/serve_node_gate.go` | `nodeGate`: the gate before the built-in node is built |
| `pkg/daemon/commands/serve_barrier_gate.go` | The daemon gate and `nodeGateOnce`: `invokeBarrierGate`, `runInitOnlyMode`, `serveUntilUnsealed`, `waitForUnseal`, the gate's state, init and unseal services |
| `pkg/api/daemon/initonly.go` | `InitOnlyServer`: the pre-unseal listeners |
| `pkg/api/rest/init_handlers.go` | `InitHandlers`: `/healthz`, `/init`, `/unseal`, and their request and response types |
| `pkg/api/daemon/barrier_grpc_service.go` | `BarrierGRPCService`, which implements `platform.v1.BarrierService` |
| `pkg/api/grpc/proto/barrier.proto` | The `BarrierService` contract |
| `sdk/go/services/barrier/client.go` | Platform SDK client for `BarrierService` |
| `pkg/cli/commands/barrier/` | `platformctl barrier` |
| `pkg/tenant/` | The per-tenant barrier methods on `tenant.Manager` — see [`docs/tenant/engineering.md`](../tenant/engineering.md) |

## 2. `barrier.Manager`

```go
func NewManager(sdk quicbaassdk.Client, config *Config, logger *slog.Logger) (*Manager, error)
func (m *Manager) SyncStatus(ctx context.Context) error
func (m *Manager) StateError() error
func (m *Manager) Initialize(ctx context.Context, secret string) error
func (m *Manager) InitializeShamir(ctx context.Context, secret string, threshold, shares int) (*quicbaassdk.QRDBBarrierInitializeShamirResponse, error)
func (m *Manager) RegisterOfficer(ctx context.Context, username string, csrPEM []byte) error
func (m *Manager) Officers(ctx context.Context) ([]string, error)
func (m *Manager) Unseal(ctx context.Context, secret string) error
func (m *Manager) UnsealWithShare(ctx context.Context, share string) (*quicbaassdk.QRDBBarrierUnsealShareResponse, error)
func (m *Manager) Seal(ctx context.Context) error
func (m *Manager) Rekey(ctx context.Context, threshold, total int) (*quicbaassdk.QRDBBarrierRekeyResponse, error)
func (m *Manager) Status(ctx context.Context) (*quicbaassdk.QRDBBarrierStatusResponse, error)
func (m *Manager) CeremonyInitialize(ctx context.Context, config *CeremonyConfig) (*CeremonyInitResult, error)
func (m *Manager) CeremonyStatus(ctx context.Context) (*CeremonyStatusInfo, error)
func (m *Manager) BeginClaimCert(ctx context.Context, username string) (*CeremonyChallenge, error)
func (m *Manager) CompleteClaimCert(ctx context.Context, username, nonceHex string, signature []byte) (*CeremonyClaimCertResult, error)
func (m *Manager) BeginClaimShare(ctx context.Context, username string) (*CeremonyChallenge, error)
func (m *Manager) CompleteClaimShare(ctx context.Context, username, nonceHex string, signature []byte) ([]byte, error)
func (m *Manager) WaitReady(ctx context.Context) error
func (m *Manager) IsSealed() bool
func (m *Manager) IsUnsealing() bool
func (m *Manager) IsInitialized() bool
func (m *Manager) Config() *Config
```

Every method calls the quicbaas SDK's `Security().Barrier()` or
`Security().Ceremony()`. Nothing in the package encrypts, splits or checks a PIN.

### Local state

The manager keeps three `atomic.Bool` flags, `initialized`, `sealed` and
`unsealing`, plus the current ready generation and the reason the state is
unknown, if it is. A new manager's state is **unknown**: the flags hold the
defaults sealed and not initialized, which say nothing about the barrier.

- `StateError` returns nil while the state is known, else the reason:
  `ErrStateNotRead` before the first read, or the failure of the last read. The
  state becomes known when `SyncStatus`, `Initialize`, `InitializeShamir`,
  `Unseal` or a completing `UnsealWithShare` succeeds, and unknown again when a
  `SyncStatus` fails. The flags then keep their last values, so a caller checks
  `StateError` before it reports them.
- An upstream answer with neither a status nor an error is `ErrNoStatus`.
- `SyncStatus` reads the upstream status. `initialized` becomes
  `InitializedAt != ""`, `sealed` becomes the upstream `Sealed`, and an unsealed
  answer opens the ready generation. A fresh barrier reports sealed with an
  empty `InitializedAt`, which is how the gate tells "uninitialized" from
  "sealed".
- `Initialize`, `InitializeShamir`, `Unseal` and a completing `UnsealWithShare`
  mark the barrier initialized and unsealed and open the ready generation.
  `Seal` marks it sealed and starts a new generation, so `WaitReady` blocks
  again.
- `UnsealWithShare` that does not meet the threshold sets `unsealing` when the
  upstream reports at least one submitted share. `Seal`, a completing share and
  an unsealed `SyncStatus` clear it. `IsUnsealing` is true only while the
  barrier is also sealed. The upstream status carries no share progress, so a
  progress reset made elsewhere is not seen here.
- **The flags are a cache.** A change made through quicbaasd directly — which is
  what `platformctl barrier` does — is visible here only after the next
  `SyncStatus`.

### Pre-checks against the cache

Some methods refuse on the cached flags without calling upstream:

| Method | Refuses with | When |
|---|---|---|
| `Initialize`, `InitializeShamir` | `ErrAlreadyInitialized` | `initialized` is set |
| `Unseal` | `ErrNotSealed` | `sealed` is clear |
| `Seal`, `Rekey` | `ErrSealed` | `sealed` is set |

A stale cache therefore produces a wrong refusal rather than a wrong action.

While the state is unknown, `Initialize` and `InitializeShamir` read the status
first. They return `ErrAlreadyInitialized` for an initialized barrier and the
read error, in a `ManagerError`, when the read fails; neither case sends an
initialize upstream. The other methods do not read first: they use the last
flags. On a manager that has never read the status, `Unseal` therefore goes
upstream and `Seal` and `Rekey` refuse with `ErrSealed`. `UnsealWithShare` has
no pre-check, and `Status` always reads upstream and changes no flag.

### Ceremony

`CeremonyInitialize` returns `ErrCeremonyNotSupported` unless
`Config.RequiresCeremony()` is true. `CompleteClaimShare` returns the share
bytes; the share is destroyed upstream once retrieved.

### Secret handling

`Initialize`, `InitializeShamir` and `Unseal` copy the secret into a byte slice
for the request and wipe that slice with `secure.Wipe` on return. The secret
parameter itself is a Go string, which cannot be wiped.

## 3. Configuration

The daemon configuration key is `barrier` (`App.BarrierConfig`, `pkg/app/app.go`).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `barrier.seal_strategy` | string | `auto` | One of `auto`, `none`, `passphrase`, `software`, `shamir`, `tpm2`, `pkcs11`; empty means `auto` |
| `barrier.shamir_threshold` | int | `0` | M of M-of-N, for a separate quicbaasd; a value above 0 is refused on the built-in node |
| `barrier.shamir_shares` | int | `0` | N of M-of-N, for a separate quicbaasd; a value above 0 is refused on the built-in node |

The strategy constants in `pkg/barrier/config.go` are `SealStrategyAuto`, `SealStrategyNone`,
`SealStrategyPassphrase`, `SealStrategySoftware` (alias of passphrase),
`SealStrategyShamir`, `SealStrategyTPM2` and `SealStrategyPKCS11`, with
`DefaultSealStrategy = SealStrategyAuto`.

`Config.Validate` (called by `NewManager`) returns `*ConfigError{Field, Message}`
when:

- the strategy is not in the set (the message lists all seven);
- either Shamir value is negative;
- only one of threshold and shares is set; or
- a set threshold breaks the Shamir split rule.

The split rule is `ValidateShamirSplit(threshold, shares)`:
`MinShamirThreshold` (2) ≤ threshold ≤ shares, else `ErrInvalidThreshold`.
It is the only copy of the rule. `Config.Validate`, `Manager.InitializeShamir`,
`Manager.Rekey`, the `barrier` CLI flags (`init-shamir`, `recovery generate`,
`rekey`) and `platformctl init --barrier-strategy=shamir` all call it. The gRPC
`Init` RPC uses `MinShamirThreshold` to choose between Shamir and
single-key mode.

`IsShamir()` is true when both Shamir values are positive. `RequiresCeremony()`
is true for `shamir`. It is also true for `passphrase`, `software`, `auto` and the
empty strategy when the threshold is at least `MinShamirThreshold`. These are the
strategies that can resolve to a passphrase seal.

### The seal of the built-in node

`App.startDAOFactory` settles the seal before it builds the node
(`prepareNodeSeal`), for `quicbaas.transport: embedded` only. It copies the
`barrier` and TPM settings into the store's configuration and calls
`Config.ResolveSeal`, whose refusals all end the start:

| Case | Result |
|---|---|
| `shamir`, or a Shamir value above 0 | `ErrSealStrategyUnavailable{Strategy, Threshold, Shares}` |
| A store without a record | `ErrStoreNotSealed{DataDir}`: an earlier release made it |
| A record that cannot be read or written | `ErrSealRecord` |
| A record, and `auto` or the recorded strategy configured | The recorded strategy |
| A record, and another strategy configured | `ErrSealStrategyChanged{Recorded, Configured}` |
| No record, `auto` | `tpm2` if `checkSealTPM` passes, else `passphrase` with the reason logged |
| No record, `tpm2`, and `checkSealTPM` fails | `ErrSealTPMUnusable{Cause}` |
| No record, any other strategy | That strategy |

The record is written before the node is built, and marked complete
(`CompleteSealRecord`) when the node is set up: on opening for a node that opens
by itself, after the `/init` ceremony for a passphrase. While the record is
incomplete and no store exists yet, another strategy may still be configured.

`checkSealTPM` returns `ErrSealTPMUnsuitable{Reason, Cause}` when
`tpm.platform-pcr` is 0, no TPM is found, the TPM is the simulator, it does not
open with its keys, its platform register holds no measurement (an empty
`tpm.golden-pcrs`), or a random value does not seal and unseal under the
platform policy. It never provisions or clears the TPM. The node's own TPM key
files are in `<quicbaas.data-dir>/tpm2-keys`.

`pkcs11` reaches the node by name only. The recovery key that go-quicbaas makes
on request has no surface here. `none` starts an unsealed node with a warning,
and the node refuses to store secrets.

### Start-up

`App` builds the manager when `barrier:` is present or the node is built in; a
built-in node without the section gets the defaults. `initBarrier`:

1. returns `ErrBarrierRequiresQuicBaaS` when the daemon has no quicbaas SDK
   client;
2. wraps a `NewManager` failure, including a validation failure, in
   `ErrBarrierInit`. Both are fatal to start-up;
3. calls `SyncStatus`. A failure is logged as a warning and start-up continues
   with the state unknown; the gate keeps reading it;
4. logs whether the barrier is sealed or unsealed.

A built-in node is open by then: its hardware seal or the operator's secret
opened it as it was built. A separate quicbaasd that is sealed stays sealed
until an operator unseals it.

The start order of `platformd serve` is: configuration, the strategy, the node
gate if a passphrase is needed, the node, then the TPM, CA and keystores, the
barrier manager, the ceremony of a waiting `/init`, the daemon gate, and the
daemon's transports.

## 4. The barrier gate

### The node gate

`nodeGate` implements `app.NodeGate` and runs before a built-in node that is
sealed with a passphrase is built:

```go
type NodeGate interface {
	Secret(setUp bool) (*secure.Secret, error)
	Started(err error)
}
```

- `Secret` binds the listeners and waits for the operator. `setUp` is the
  record's completeness: false serves `/init` in state `uninitialized`, true
  serves `/unseal` in state `sealed`. The wait is outside the node's startup
  timeout and ends with the daemon's context.
- The app builds the node with the secret, destroys it, and reports the outcome
  to `Started`. An error that `quicbaas.IsSealRefused` names answers the request
  with 403 and `Secret` is called again. Any other error answers 500 and ends
  the start.
- `/unseal` is answered when the node is open. `/init` stays open until the app is
  complete; `finishNodeGate` then runs the gate's init service (below) on the open
  node, answers with the bundle and completes the record. If an earlier start
  ran the ceremony but ended before recording it, no bundle is issued again
  (409) and the record is completed.
- A repeated `/init` or `/unseal` is compared with the secret that opened the node by
  an HMAC under a key that is random for each process.
- `/init` runs `planBarrierInit` first, so a request the ceremony would refuse
  does not seal the node.

`runServe` initializes the app a second time when it provisions the TPM, which
can build the node again. `nodeGateOnce` wraps the gate for both: it keeps a
copy of the secret in protected memory once that secret opened the node, answers
the second build with it, and destroys it when the app is complete. If the node
refuses the kept secret, the operator is asked.

An app without a `NodeGate` and without a secret does not start a node sealed with
a passphrase: `ErrSealSecretRequired`. `daemon.StartEmbeddedHost`, which
`platformctl` uses for its embedded transport, is such an app. No command of
`platformd` calls it.

### The daemon gate

`invokeBarrierGate(ctx, app, logger)` is called from both daemon entry points in
`pkg/daemon/commands/serve.go` before `daemon.New`. It runs `initOnlyGate`, a
package variable that points at `runInitOnlyMode` and that tests replace.

`runInitOnlyMode` first ends the node gate (`finishNodeGate`) and returns for a
built-in node with the strategy `none`. Then it:

1. Returns `ErrBarrierGateRequiresApp` for a nil app.
2. Builds the state provider, which reports `uninitialized`, `sealed`,
   `unsealing` or `unsealed` from the manager's `IsInitialized`, `IsUnsealing`
   and `IsSealed`. While `StateError` is set it calls `SyncStatus` first and
   returns the error when that read fails, never one of the four states. The
   services hold the manager through `gateBarrier`, the
   narrow interface they drive. An app with no manager yields a nil
   `gateBarrier`, never a nil `*Manager` inside a non-nil interface.
3. Wires the init service only when the app has a quicbaas SDK client, and the
   unseal service only when the app has a manager. An unwired service answers
   `503`.
4. Starts an `InitOnlyServer` on the `--socket-path` Unix socket and
   `127.0.0.1:9446`.
5. Calls `waitForUnseal`, then stops the server whatever the outcome.

`waitForUnseal` returns at once when the app has no manager, or when the manager
knows that the barrier is initialized and unsealed. Otherwise it selects over
context cancellation, the manager's `WaitReady` and a one-second ticker that
calls `SyncStatus`. A failed `SyncStatus` is retried on the next tick. An unknown
state never releases the gate, whatever the cached flags or the ready signal say.

### When the state cannot be read

While the state is unknown and reading it again fails, `/healthz`, `/init` and
`/unseal` answer `503` with `ErrPlatformStateUnavailable` as the `error` and no
`state` field, and call no service. The reply omits the read error; the log has
it. The next read that succeeds ends this without a restart.

The state provider and `waitForUnseal` each log their own failed reads
(`stateReadFailures`): the first one, and each change of the error, as a
warning; repeats of the same error at debug level. A read that succeeds starts
this over.

An init or an unseal that succeeded keeps its `200` when a later read fails, and
reports the state the operation left in the manager's flags.

### `InitOnlyServer`

`InitOnlyConfig` fields and defaults:

| Field | Default |
|---|---|
| `SocketPath` | `/run/platformd.sock` |
| `SocketMode` | `0660` |
| `HTTPListenAddr` | `DefaultInitOnlyHTTPAddr`, `127.0.0.1:9446` |
| `State` | required — `ErrInitOnlyMissingState` |
| `Logger` | required — `ErrInitOnlyMissingLogger` |
| `Init`, `Unseal` | optional; nil answers `503` |
| `InitAttemptBurst` | 5 |
| `InitAttemptInterval` | 12 s |
| `ShutdownTimeout` | 10 s |
| `UnixHandler` | the same three-route mux as the HTTP listener |

`Start` binds HTTP first, then removes any stale socket and binds the Unix
socket. `listenUnixSocket` binds it inside a private `0700` directory, sets the
mode there and only then renames it into place, so the socket is never reachable
with a wider mode. Any failure, a failed `chmod` included, is
`ErrInitOnlyListenerFailed{Address, Cause}` and stops the gate. A second
`Start` returns `ErrInitOnlyAlreadyRunning`, and `Stop` on a stopped server
returns `ErrInitOnlyNotRunning`. Both listeners use a 5-second
`ReadHeaderTimeout`.

### The gate's `/init`

The handler rate limits every attempt first (per key: the socket peer uid from
`SO_PEERCRED`, or one shared key for loopback HTTP; `InitOnlyConfig.InitAttemptBurst` 5, `InitAttemptInterval` 12 s), answering
`429` with `ErrInitRateLimited`. A state other than `uninitialized` goes to the
init service's `Replay`, which answers the retained response or `409`.

The gate's init service:

1. Plans the barrier step from `barrier.seal_strategy` (`planBarrierInit`):
   a strategy outside `barrierInitStrategies` is
   `ErrBarrierStrategyUnsupported` (`500`); an empty `user_pin` is
   `ErrInitInvalidRequest{ErrBarrierInitMissingSecret}`, and a `shamir` quorum
   outside `2 <= threshold <= shares` is
   `ErrInitInvalidRequest{ErrBarrierShamirQuorum}` (both `400`).
   `validateInitOfficers` then checks the officer set: `ErrBarrierInitOfficers`,
   `ErrBarrierInitOfficerInvalid` or `ErrBarrierInitOfficerCSRNotPEM`, each
   inside `ErrInitInvalidRequest` (`400`).
2. For `shamir`, reads `Manager.Status` (`requireQuorumBarrier`). A registered
   strategy other than `shamir`, or no manager, is
   `ErrInitBarrierConflict{ErrBarrierShamirUnenforceable}` (`409`); a failed
   read is `ErrBarrierStatusUnavailable` (`500`).
3. Under its mutex, digests the request (SHA-256). When a response is already
   retained, an identical request from the issuing socket uid re-runs steps 5–6
   and gets the retained response; anything else is `ErrInitAlreadyIssued`
   (`409`).
4. Calls the quicbaas ceremony backend (`CeremonyBackend.Initialize`) with
   `so_pin`, `user_pin`, a `"M-of-N"` threshold built from `threshold` and
   `shares` (empty unless both are positive), the officers, `hostname`, `sans`
   and `credential_seal_strategy`. The backend mints the admin bundle from the
   platform CA before the ceremony. The response is retained
   (`newIssuedInit`: digest, caller uid, the admin key in a `pkg/memguard`
   enclave) **before** the barrier step.
5. Unless the manager already reports initialized, calls `Manager.Initialize(ctx,
   user_pin)`, **using the user PIN as the barrier secret**. For `shamir` it
   first enrolls each officer not yet enrolled (`enrollBarrierOfficers`), then
   calls `Manager.InitializeShamir(ctx, user_pin, threshold, shares)`; the Shamir
   strategy splits the barrier's own key, not the PIN. An error fails
   the request with `ErrBarrierInitFailed{Cause}`, which unwraps to the
   manager's error; the retained response lets an identical retry re-attempt it.
6. Calls `SyncStatus`. An error is logged as a warning. The response then
   reports the flags `Initialize` cached, which are already correct.
7. Returns `ceremony_id`, `initialized_at`, `spki_pin`, `admin_cert_pem`,
   `admin_key_pem` and the current `state`, and destroys the retained key once
   the state is `unsealed`. The backend copies `spki_pin` from the upstream
   `CeremonyInitializeResponse.SPKIPin`. It also uses that value as
   `ceremony_id`, because upstream returns no ceremony ID.

The ceremony and the barrier initialize are two upstream calls, not one
transaction. If the ceremony succeeds and the barrier initialize fails, the
ceremony stays initialized; only an identical Unix-socket retry from the
issuing uid can finish the barrier step.

The handlers decode with `DisallowUnknownFields`, so a body that carries a field
the request does not define, such as `barrier_strategy`, is a `400`.
`serviceErrorStatus` maps a service error that wraps `ErrMissingRequiredField`,
`ErrInvalidRequestBody` or `ErrInitInvalidRequest` to `400`, and
`ErrInitAlreadyIssued` or `ErrInitBarrierConflict` to `409`. Any other service
error takes its status from `barrier.Code`, else `500`.
[api.md §2](api.md#2-the-barrier-gate) shows
the wire behaviour.

### The gate's `/unseal`

A non-empty `secret` goes to `Manager.Unseal`, and a non-empty `share` to
`Manager.UnsealWithShare`. If both are present, `secret` wins. If neither is,
the gate returns `ErrMissingRequiredField{Field: "secret or share"}`, a `400`.

This is the daemon gate, for a separate quicbaasd. The node gate takes `secret`
only: a body without it, a share included, is
`ErrMissingRequiredField{Field: "secret"}`.

## 5. `BarrierGRPCService`

| RPC | Behaviour |
|---|---|
| `Init` | `threshold >= 2` → `InitializeShamir(secret, threshold, shares)`, response `SHAMIR` with `threshold`, `shares_total`, `share_count`. Otherwise `Initialize(secret)`, response `SINGLE_KEY`. Neither path has a root token to return; `root_token` (4) is reserved. |
| `GetStatus` | One `Manager.Status` call fills every field, never the cached flags: `sealed`; `initialized` = `InitializedAt != ""`, as `SyncStatus` decides it; `threshold` and `shares_total` from `ShamirThreshold` and `ShamirTotal`; `initialized_at` parsed as RFC 3339, left unset with a warning log when it does not parse. `strategyToProto` maps the strategy: a non-zero threshold or `shamir` → `SHAMIR`; `passphrase`, `software`, `tpm2`, `pkcs11`, `system-barrier` → `SINGLE_KEY`; anything else `UNSPECIFIED`. `shares_provided` (7) is reserved — upstream status has no share progress. |
| `Unseal` | When `Config.IsShamir()` (both Shamir values are set), `secret` is submitted as a share and the response carries `sealed`, `shares_provided`, `shares_threshold`. Otherwise a direct unseal. |
| `Seal` | `Manager.Seal`. |
| `Rekey` | `Manager.Rekey(threshold, shares)`. `threshold`, `shares_total` and `share_count` come from the SDK rekey response, and the strategy is `strategyToProto("", Threshold)`: `SHAMIR` for the split upstream reports, `UNSPECIFIED` if it reports none. The SDK rekey response has no strategy name; upstream rekey is Shamir-only. |

A nil manager answers `codes.Unavailable`. Every other error goes through
`barrierErrorToGRPC`, which takes its code from `barrier.Code`
(`pkg/barrier/error_codes.go`) and keeps the error's own message. The REST
gate's `serviceErrorStatus` uses the same function and turns the code into an
HTTP status with `grpcCodeToHTTPStatus`, so the two transports cannot disagree.

`barrier.Code` looks through the whole chain with `errors.Is` and `errors.As`,
in this order, each by a lookup table:

| Error in the chain | Code |
|---|---|
| `ErrAlreadyInitialized` | `AlreadyExists` |
| `ErrNotInitialized`, `ErrSealed`, `ErrNotSealed`, `ErrCeremonyNotSupported` | `FailedPrecondition` |
| `ErrEmptySecret`, `ErrEmptyShare`, `ErrInvalidThreshold`, `ErrNilContext`, `ErrEmptyUsername`, `ErrEmptyNonce`, `ErrEmptySignature` | `InvalidArgument` |
| `ErrNilSDKClient`, `ErrNilConfig` | `Internal` |
| `context.Canceled`, `context.DeadlineExceeded` | `Canceled`, `DeadlineExceeded` |
| A gRPC status (upstream gRPC transport) | Its code; `OK` and `Unknown` fall through |
| `*sdkerrors.QBError` | `quicbaasCodes` by `QBError.Code` |
| Anything else | `Internal` |

The manager returns its pre-check sentinels bare and wraps every upstream
failure in `ManagerError`, so a chain carries at most one sentinel and the
table order cannot change the answer. Over the embedded transport the upstream
seal errors (a wrong secret, for example) carry no code the platform can read —
the quicbaas SDK does not re-export the qrdb seal sentinels — and come out as
`Internal`. The node gate does not depend on this: it classifies the failed
start with `quicbaas.IsSealRefused` and answers `PermissionDenied`.

## 6. Errors

`pkg/barrier` sentinels: `ErrNotInitialized`, `ErrAlreadyInitialized`,
`ErrSealed`, `ErrNotSealed`, `ErrNilSDKClient`, `ErrNilConfig`, `ErrNilContext`,
`ErrEmptySecret`, `ErrEmptyShare`, `ErrInvalidThreshold`,
`ErrCeremonyNotSupported`, `ErrEmptyUsername`, `ErrEmptyNonce`,
`ErrEmptySignature`, `ErrEmptyCSR`, `ErrStateNotRead`, `ErrNoStatus`. Upstream
failures are wrapped in `*ManagerError{Op, Err}`, which unwraps. `barrier.Code`
classifies them for every transport ([§5](#5-barriergrpcservice)); `ErrEmptyCSR`,
`ErrStateNotRead` and `ErrNoStatus` have no entry of their own and are
`Internal`.

The gate's REST handlers use `ErrInitNotPermitted{Current}`,
`ErrUnsealNotPermitted{Current}`, `ErrBarrierInitServiceUnavailable{}`,
`ErrBarrierUnsealServiceUnavailable{}`, `ErrPlatformStateUnavailable{}`,
`ErrInitRateLimited`,
`ErrInitAlreadyIssued`, `ErrInitInvalidRequest{Err}` and
`ErrInitBarrierConflict{Err}`. The gate itself adds
`ErrBarrierGateRequiresApp`,
`ErrBarrierInitFailed{Cause}`, `ErrBarrierStrategyUnsupported`,
`ErrBarrierInitMissingSecret`, `ErrBarrierShamirQuorum`,
`ErrBarrierInitOfficers`, `ErrBarrierInitOfficerInvalid`,
`ErrBarrierInitOfficerCSRNotPEM`,
`ErrBarrierShamirUnenforceable` and `ErrBarrierStatusUnavailable`. Request
validation reuses the REST package's `ErrMissingRequiredField`.

The node gate refuses with `*ErrNodeGate{Reason}`, whose code the handlers map: 403
for a secret that does not open the node, 409 for a second `/init` while one
runs or after the ceremony ran, 503 while the daemon ends or starts over, 500
when the node did not start. The seal errors of a built-in node are in
[§3](#the-seal-of-the-built-in-node).

The CLI's typed errors are listed in [cli.md §4](cli.md#4-validation).

## 7. Invariants

1. **No production transport binds while the configured barrier is sealed.** The
   gate returns before `daemon.New` runs only once the barrier is unsealed or the
   context ends.
2. **Wrong state is a conflict, never a silent success.** `/init` outside
   `uninitialized` and `/unseal` outside `sealed`/`unsealing` answer `409`.
3. **Share material is not returned by init, rekey or recovery generation** on
   any platform surface.
4. **No barrier crypto in this repository.** Every operation is an SDK call.
5. **A built-in node is never built before its seal is settled and recorded**, and
   one sealed with a passphrase not before the operator's secret is there.
6. **A recorded strategy never changes.** A node sealed to the TPM does not fall
   back to a passphrase.
7. **The operator's secret is not kept.** It is destroyed once the node has
   opened, and by the end of `App.Init` if the start provisions the TPM.

## 8. Concurrency

The cached flags are `atomic.Bool`. The ready signal is an
`atomic.Pointer[readyGate]`: each generation holds a channel and an
`atomic.Bool`, and `signalReady` closes the current generation's channel only
when its `CompareAndSwap(false, true)` wins. Any number of unseal paths — init,
unseal, a completing share, `SyncStatus` — can signal together; the channel
closes once. `Seal` stores a new generation atomically, so `WaitReady` always
waits on a whole generation, old or new, never a torn one.

`Seal` stores `sealed` before it swaps the generation. An unseal that lands
between the two leaves the manager reporting unsealed with an unopened
generation: a waiter blocks until the next signal (the gate's one-second
`SyncStatus` supplies it) rather than passing while the manager reports sealed.

`TestManager_ConcurrentSealWaitReadySignal` and
`TestManager_ConcurrentUnsealSignalsDoNotPanic` hold this under `-race`.

## 9. Tests

| Kind | Where |
|---|---|
| Unit | `pkg/barrier/{manager,config,errors,error_codes}_test.go`, `pkg/app/barrier_cov2_test.go`, `pkg/app/node_seal_test.go`, `pkg/storage/quicbaas/seal_test.go`, `pkg/daemon/commands/serve_node_gate_test.go`, `pkg/daemon/commands/serve_barrier_gate{,_unseal}_test.go`, `pkg/api/rest/init_handlers_test.go`, `pkg/app/backends/ceremony_test.go`, `pkg/api/daemon/initonly_test.go`, `pkg/api/daemon/barrier_grpc_service_test.go`, `pkg/cli/commands/barrier/barrier_test.go`, `pkg/tenant/barrier_test.go` |
| Route golden | `pkg/api/daemon/initonly_routes_test.go` — `TestInitOnlyServer_EveryRouteStillExists` (public surface guard `rest-init-route-golden`): the pre-unseal routes must match `pkg/api/daemon/testdata/initonly_routes.golden`, each listed method and path must answer 200 from its own handler on both listeners, and an unlisted method must answer 405 |
| Integration | `test/integration/barrier_gate/` — `TestM6_WarmBoot_UnsealThenTransitions`: a real daemon and TPM restart sealed, the gate reports `sealed`, and `POST /unseal` releases it. `TestNodeSeal_TPMAsksNobody`: a node sealed to its TPM starts without the gate. `TestNodeSeal_KeylessTPMWaitsForTheOperator`: with a TPM that is not provisioned, `auto` waits for the operator. The gate's serve-until-unsealed contract itself is unit-tested by `pkg/daemon/commands/serve_barrier_gate_unseal_test.go` |

Run one package with `make test-pkg PKG=./pkg/barrier/`.

## 10. Related

- [architecture.md](architecture.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/bootstrap/engineering.md`](../bootstrap/engineering.md) — first boot and the ceremony
- [`docs/tenant/engineering.md`](../tenant/engineering.md) — the per-tenant barrier
