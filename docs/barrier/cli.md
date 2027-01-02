# Barrier CLI

> **Status: NORMATIVE** · Scope: `platformctl barrier` (`pkg/cli/commands/barrier/`) · Last verified: 2027-01-02
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) ·
> cli (this file) · [api.md](api.md) · [user.md](user.md).

Nine verbs. `platformctl tenant barrier` is a different capability,
documented in [`docs/tenant/cli.md`](../tenant/cli.md#5-platformctl-tenant-barrier).

## 1. Verb tree

```
platformctl barrier status
platformctl barrier init            --barrier-strategy <none|passphrase|shamir>
                                    --passphrase <pp> [--so-pin <pin> --user-pin <pin>]
platformctl barrier init-shamir     --passphrase <pp> --threshold <M> --total <N>
                                    [--so-pin <pin> --user-pin <pin>]
platformctl barrier unseal          --passphrase <pp>
platformctl barrier unseal-shares   --share <s> [--share <s> ...] | --shares-file <path|->
platformctl barrier seal            [-y|--assume-yes]
platformctl barrier rekey           [--so-pin <pin>] [--threshold <M> --total <N>]
platformctl barrier recovery generate --threshold <M> --total <N> [--so-pin <pin>]
platformctl barrier recovery recover  --share <s> [--share <s> ...]
```

`init --barrier-strategy none` takes neither a passphrase nor PINs. No flag is
marked required in cobra. "Required" below means the verb's
validator rejects the call before any connection is opened.

| Verb | Flags | Upstream call |
|---|---|---|
| `status` | none | `BarrierStatus` |
| `init` | `--barrier-strategy` (required: `none`, `passphrase`, `shamir`); `--passphrase` (required unless `none`, rejected with `none`); `--so-pin`, `--user-pin` (both or neither; rejected with `none`) | `BarrierInitialize` |
| `init-shamir` | `--passphrase` (required); `--threshold`, `--total` (`2 ≤ M ≤ N`); `--so-pin`, `--user-pin` (both or neither) | `BarrierInitializeShamir` |
| `unseal` | `--passphrase` (required) | `BarrierUnseal` |
| `unseal-shares` | `--share` (repeatable) **or** `--shares-file` (newline-delimited, blank lines skipped, `-` reads stdin) | `BarrierUnsealWithShares` |
| `seal` | `-y`/`--assume-yes` skips the prompt. No PIN: `BarrierSeal` takes no request, so `--so-pin` is rejected as an unknown flag. | `BarrierSeal` |
| `rekey` | `--so-pin`; `--threshold`, `--total` (paired; `2 ≤ M ≤ N`). The CLI accepts both omitted and sends zeros, which quicbaasd refuses, so give both. Shamir barriers only, while unsealed. No `--user-pin`. | `BarrierRekey` |
| `recovery generate` | `--threshold`, `--total` (required, `2 ≤ M ≤ N`); `--so-pin` | `BarrierGenerateRecoveryKeys` |
| `recovery recover` | `--share` (repeatable, at least one) | `BarrierRecoverWithKeys` |

Flag types and defaults:

| Flag | Type | Default | Verbs |
|---|---|---|---|
| `--barrier-strategy` | string | empty | `init` |
| `--passphrase` | string | empty | `init`, `init-shamir`, `unseal` |
| `--so-pin` | string | empty | `init`, `init-shamir`, `rekey`, `recovery generate` |
| `--user-pin` | string | empty | `init`, `init-shamir` |
| `--threshold`, `--total` | int | `0` | `init-shamir`, `rekey`, `recovery generate` |
| `--share` | string, repeatable | none | `unseal-shares`, `recovery recover` |
| `--shares-file` | string | empty | `unseal-shares` |
| `-y`, `--assume-yes` | bool | `false` | `seal` |

**`--passphrase` is not a PIN.** The two kinds of secret do different jobs:

| Flag | Job |
|---|---|
| `--passphrase` | The seal strategy's wrapping secret. `passphrase` derives the wrapping key from it, and `none` takes none. For `shamir` the CLI requires it, but a barrier sealed by the Shamir strategy splits its own key and does not use it. |
| `--so-pin`, `--user-pin` | The two-PIN dual-control pair, set at init when quicbaasd has a PIN backend. `rekey` and `recovery generate` send `--so-pin` for quicbaasd to check. The CLI enforces "both or neither" before anything is sent. |

`seal` asks `Sealing the barrier will block all data-plane access until unsealed.
Proceed? [y/N]:` and proceeds only on `y` or `yes`.

## 2. Where the verbs go

**Every verb goes to quicbaasd, not to platformd.** The command opens the CLI's
platform SDK client, takes its quicbaas client (`Client.QuicBaaS()`) and calls
`Security().Barrier()` on it. platformd's `BarrierService` is not involved.

**The verbs therefore do not reach the node built into platformd**
(`quicbaas.transport: embedded`). That node is sealed at its first start with the
strategy `barrier.seal_strategy` in the daemon's configuration resolves to, and
it is opened through the gate ([user.md](user.md#first-start-on-a-new-node)).
`--barrier-strategy` has no value `auto`, `tpm2` or `pkcs11`, and `shamir` is
available on a separate quicbaasd only.

**The root `--transport` flag does not select this connection.** It selects the
platformd connection. The quicbaasd connection is resolved separately:

| Setting | Source, highest priority first | Default |
|---|---|---|
| Address | `PLATFORMCTL_QUICBAAS_ADDR`; the context's `quicbaas_addr` | Local context: `/run/quicbaas.sock`. Remote context: the context's `server` |
| Transport | `PLATFORMCTL_QUICBAAS_TRANSPORT`; the context's `quicbaas_transport` | Local context: `unix`. Remote context: the context's platformd protocol |
| TLS | Local context: `quicbaas_ca_cert`, `quicbaas_client_cert`, `quicbaas_client_key`. Remote context: its `ca_cert`, `client_cert`, `client_key` | None |

Transport values are `unix`, `grpc`, `rest`, `quic` and `mcp`. Empty or `grpc`
lets the quicbaas SDK auto-detect from the address: an HTTP URL means REST, a
`.sock` path means Unix, and anything else means gRPC. Any other value,
`embedded` included, fails with `ErrProtocolNotSupported` (wrapped in
`ErrQuicBaaSInitFailed`).

With no resolvable address, every verb fails with `ErrQuicBaaSNotConfigured`.

**TLS is required on every transport, Unix included.** The quicbaas SDK refuses
to build a client without it, and the CLI never falls back to plaintext. A
context with no quicbaas TLS files fails every verb with
`ErrQuicBaaSTLSNotConfigured` (wrapped in `ErrQuicBaaSInitFailed`). The local
context's TLS fields are separate from platformd's connection, which uses peer
credentials on its Unix socket and no TLS.

## 3. Output

`-o json` and `-o yaml` print the upstream response, or `{ok, ...}` for verbs
whose upstream call returns nothing. The default table output prints:

| Verb | Table output |
|---|---|
| `status` | Sealed, Strategy, Hardware Backed, Initialized At |
| `init` | "Barrier initialized successfully", Strategy |
| `init-shamir` | Threshold, Total Shares, Shares Sealed |
| `rekey` | Threshold, Total Shares, Shares Sealed |
| `recovery generate` | Threshold, Total, Shares Sealed |
| `unseal`, `unseal-shares`, `seal`, `recovery recover` | A success line |

`unseal-shares` and `recovery recover` add `shares_submitted` in JSON and YAML.
No verb prints share material: upstream returns none. `init-shamir`, `rekey`
and `recovery generate` report how many shares were sealed to officers, and
their help says so.

| Shares from | Claimed with |
|---|---|
| `init-shamir`, `rekey` | `platformctl ceremony claim-share begin`, then `complete` (the ceremony's officer share claim) |
| `recovery generate` | The upstream recovery share claim. platformctl has no verb for it. |

Any other `-o` value fails with `ErrInvalidOutputFormat`.

## 4. Validation

Typed errors are in `pkg/cli/commands/barrier/errors.go`.

| Rule | Verb(s) | Error |
|---|---|---|
| `--barrier-strategy` not `none`, `passphrase` or `shamir` | `init` | `ErrInvalidBarrierStrategy` |
| `--passphrase` given with `none` | `init` | `ErrSecretNotAllowed` |
| `--so-pin` or `--user-pin` given with `none` | `init` | `PINsNotAllowedError{Flag}` |
| `--passphrase` empty | `init` | `ErrSecretRequired` |
| `--passphrase` empty | `init-shamir`, `unseal` | `ErrMissingSecret` |
| `--user-pin` without `--so-pin` | `init`, `init-shamir` | `ErrUserPinRequiresSOPin` |
| `--so-pin` without `--user-pin` | `init`, `init-shamir` | `ErrSOPinRequiresUserPin` |
| `--total` below 2 | `init-shamir`, `recovery generate`, `rekey` when set | `ErrInvalidTotal` |
| `--threshold` below 2 or above `--total` | `init-shamir`, `recovery generate`, `rekey` when set | `ErrInvalidThreshold` |
| Only one of `--threshold`, `--total` | `rekey` | `ErrRekeyPartialFlags` |
| Both `--share` and `--shares-file` | `unseal-shares` | `ErrShareSourcesConflict` |
| Neither source, or an empty shares file | `unseal-shares` | `ErrMissingShares` |
| No `--share` | `recovery recover` | `ErrMissingShares` |
| Shares file unreadable | `unseal-shares` | `ErrSharesFileReadFailed` |
| Prompt answered other than `y`/`yes` | `seal` | `ErrSealCancelled` |

Upstream failures are wrapped per verb: `ErrBarrierInitFailed`,
`ErrBarrierInitShamirFailed`, `ErrBarrierStatusFailed`,
`ErrBarrierUnsealFailed`, `ErrBarrierUnsealSharesFailed`,
`ErrBarrierSealFailed`, `ErrBarrierRekeyFailed`,
`ErrBarrierRecoveryGenerateFailed`, `ErrBarrierRecoveryRecoverFailed`.

## 5. Help text

The help is held to this file by tests in `barrier_test.go`: no share-creating
verb promises shares on stdout, and `rekey` names the claim verb that exists.

## 6. Not on the CLI

- The platform gate routes (`/healthz`, `/init`, `/unseal`) — use `curl`; see
  [user.md](user.md#first-start-on-a-new-node).
- platformd's `BarrierService` — reachable through the platform SDK; see
  [api.md](api.md).
- Officer enrollment and share claims — under `platformctl ceremony`, not
  `barrier`; recovery share claims are upstream only (§3). See
  [`docs/bootstrap/`](../bootstrap/).

## 7. Examples

An unencrypted barrier, for development only:

```sh
platformctl barrier init --barrier-strategy none
```

Passphrase strategy with the PIN pair:

```sh
platformctl barrier init --barrier-strategy passphrase \
  --passphrase '<wrapping-passphrase>' --so-pin '<so-pin>' --user-pin '<user-pin>'
platformctl barrier status
platformctl barrier seal -y
platformctl barrier unseal --passphrase '<wrapping-passphrase>'
```

Shamir 3-of-5, with shares read from stdin at unseal:

```sh
platformctl barrier init-shamir --passphrase '<seed>' --threshold 3 --total 5 \
  --so-pin '<so-pin>' --user-pin '<user-pin>'
platformctl barrier unseal-shares --shares-file - < shares.txt
platformctl barrier unseal-shares --share '<s1>' --share '<s2>' --share '<s3>'
```

Rekey to a new layout, then generate and use recovery shares:

```sh
platformctl barrier rekey --so-pin '<so-pin>' --threshold 3 --total 7
platformctl barrier recovery generate --threshold 3 --total 5 --so-pin '<so-pin>'
platformctl barrier recovery recover --share '<r1>' --share '<r2>' --share '<r3>'
```

## `platformctl ceremony`

The `platformctl ceremony` command reference, wire mapping and scopes.

Ceremony operations for barrier initialization and officer enrollment.

Routes through `platform.Client.Ceremony()` and the platform SDK ceremony
service adapter, which terminates at the canonical ceremony backend. The
platform repo provides the CLI binding and a thin server-side backend
(`CeremonyBackend`, `pkg/app/backends/ceremony.go`) that delegates every call
to the SDK's barrier ceremony service and mints the admin bundle on Init.

`platformd serve` wires the production ceremony backend (the QuicBaaS SDK
ceremony service, plus the platform CA as the admin bundle issuer) into
every transport once the barrier is unsealed. A daemon that reaches that
point without an SDK client refuses to start (`ErrServeStartup{Phase: "SDK
backends"}`), so `ceremony: backend not configured` is never the answer of a
running platformd. An embedded host, which platformctl starts in its own
process for the `embedded` transport, wires the same
backend and likewise refuses to start without an SDK client. It has no gate that
asks for a secret, so it refuses to start a node that is sealed with a passphrase
(`ErrSealSecretRequired`).

The subcommands honor the [global flags](../daemon/cli.md) `--config`,
`--context`, `--transport`, `--server`, `--output`. Every flag of a subcommand
is a string with an empty default; the tables say which are required.

### Subcommands

#### `ceremony init`

`platformctl ceremony init` exits non-zero with `CanonicalRedirectError`. Use
the root `platformctl init` ([`docs/bootstrap/cli.md`](../bootstrap/cli.md) §1a),
which drives the pre-unseal `POST /init` — the only init surface that exists
before unseal ([`docs/daemon/api.md`](../daemon/api.md) §1). The
`CeremonyService.Init` RPC below remains for SDK callers that hold
`ceremony:write` on an already-unsealed daemon.

The Init reply carries `ceremony_id`, `state`, `initialized_at`, `spki_pin`,
`admin_cert_pem` and `admin_key_pem` on every transport (gRPC `AdminCertPem` /
`AdminKeyPem` / `SpkiPin`). The daemon mints the admin client certificate from
the platform CA **before** it touches the ceremony, so a minting failure leaves
the platform uninitialized and retryable. The admin key is not stored anywhere:
the Init reply is its only copy, and the only admin credential the platform
issues ([`docs/bootstrap/cli.md`](../bootstrap/cli.md) §1a).

#### `ceremony status`

Print the current ceremony state. No flags of its own.

```
platformctl ceremony status
```

#### `ceremony claim-cert begin`

Start an officer cert-claim challenge. The server issues a nonce that the
officer must sign with their authenticator. The CLI checks the authenticator
flags; the daemon passes only the username on to the ceremony
(`pkg/app/backends/ceremony.go`).

| Flag | Type | Default | Required | Meaning |
|------|------|---------|----------|---------|
| `--username` | string | _(empty)_ | yes | Officer username |
| `--authenticator-type` | string | _(empty)_ | yes | `piv`, `fido2` or `software` |
| `--slot` | string | _(empty)_ | with `piv` | PIV slot, such as `9a` |
| `--credential-id` | string | _(empty)_ | with `fido2` | FIDO2 credential ID |

```
# PIV
platformctl ceremony claim-cert begin \
    --username alice \
    --authenticator-type piv \
    --slot 9a

# FIDO2
platformctl ceremony claim-cert begin \
    --username alice \
    --authenticator-type fido2 \
    --credential-id <credential-id>
```

#### `ceremony claim-cert complete`

Submit the signature over the nonce; receive the issued officer certificate
and intermediate chain.

| Flag | Type | Default | Required | Meaning |
|------|------|---------|----------|---------|
| `--username` | string | _(empty)_ | yes | Officer username |
| `--nonce` | string | _(empty)_ | yes | Nonce from `claim-cert begin` |
| `--signature` | string | _(empty)_ | yes | Signature over the nonce, base64 |

```
platformctl ceremony claim-cert complete \
    --username alice \
    --nonce <nonce> \
    --signature <base64 signature>
```

#### `ceremony claim-share begin`

Request a share-claim challenge nonce. The officer signs the nonce with the
private key matching their claimed certificate.

| Flag | Type | Default | Required | Meaning |
|------|------|---------|----------|---------|
| `--username` | string | _(empty)_ | yes | Officer username |

```
platformctl ceremony claim-share begin --username alice
```

#### `ceremony claim-share complete`

Submit the signature over the nonce; receive the caller's Shamir share.
Only returned once.

| Flag | Type | Default | Required | Meaning |
|------|------|---------|----------|---------|
| `--username` | string | _(empty)_ | yes | Officer username |
| `--nonce` | string | _(empty)_ | yes | Nonce from `claim-share begin` |
| `--signature` | string | _(empty)_ | yes | Signature over the nonce, base64 |

```
platformctl ceremony claim-share complete \
    --username alice \
    --nonce <nonce> \
    --signature <base64 signature>
```

#### `ceremony sign-csr`

Sign a CSR with the ceremony CA.

| Flag | Type | Default | Required | Meaning |
|------|------|---------|----------|---------|
| `--username` | string | _(empty)_ | yes | Officer username |
| `--so-pin` | string | _(empty)_ | yes | Security officer PIN |
| `--csr-file` | string | _(empty)_ | yes | Path of the CSR (PEM) |
| `--role` | string | _(empty)_ | yes | `so`, `admin` or `user` |

```
platformctl ceremony sign-csr \
    --username alice \
    --so-pin <so-pin> \
    --csr-file ./alice.csr \
    --role admin
```

### Exit codes

`platformctl ceremony` returns non-zero on any error. A missing or invalid flag
is refused before a connection is opened, with a typed error from
`pkg/cli/commands/ceremony/errors.go`. A failed call returns a typed error from
`sdk/go/services/ceremony/errors.go` that wraps the error of the selected
platform SDK transport.

### Wire surface

Every subcommand except `init` maps 1:1 to a REST endpoint, gRPC RPC, QUIC
opcode, and MCP tool. The `ceremony init` rows below name the call that SDK
callers use; the subcommand itself only redirects. The CLI opens the selected platform SDK transport and dispatches
through the ceremony service client exposed by `platform.Client.Ceremony()`;
there is no transport-local placeholder for ceremony verbs.

| Subcommand | REST (POST unless noted) | MCP tool |
|------------|--------------------------|----------|
| `ceremony init` | `POST /api/v1/ceremony/init` | `platform_ceremony_init` |
| `ceremony status` | `GET /api/v1/ceremony/status` | `platform_ceremony_status` |
| `ceremony claim-cert begin` | `POST /api/v1/ceremony/claim-cert/begin` | `platform_ceremony_claim_cert_begin` |
| `ceremony claim-cert complete` | `POST /api/v1/ceremony/claim-cert/complete` | `platform_ceremony_claim_cert_complete` |
| `ceremony claim-share begin` | `POST /api/v1/ceremony/claim-share/begin` | `platform_ceremony_claim_share_begin` |
| `ceremony claim-share complete` | `POST /api/v1/ceremony/claim-share/complete` | `platform_ceremony_claim_share_complete` |
| `ceremony sign-csr` | `POST /api/v1/ceremony/sign-csr` | `platform_ceremony_sign_csr` |

REST responses use snake_case JSON. `claim-cert complete` and `sign-csr`
answer the issued certificate as `certificate_pem` and `chain_pem` on REST
and MCP alike, the proto's field names; the SDK response types carry them as
`Certificate` and `Chain`. `sign-csr` fills the certificate only; its chain is
empty. MCP tool names follow the
`platform_{module}_{verb}` convention. gRPC service names and QUIC opcodes
are in `pkg/api/grpc/proto/ceremony.proto` and `sdk/go/wire/quicwire/phase35_opcodes.go`
respectively.

#### Transports and scopes

The SDK client for each transport is tested against the daemon's real handlers.
QUIC uses category opcode `0x9A` with the sub-opcode in `payload[0]`.
The embedded transport dispatches every RPC in-process through
`ServiceRegistry.Ceremony`.

| Subcommand | gRPC method (`platform.v1.CeremonyService`) | QUIC sub-opcode | QUIC / MCP scope | gRPC / REST scope |
|------------|---------------------------------------------|-----------------|------------------|------------|
| `ceremony init` | `Init` | `0x01` | `ceremony:write` | `ceremony:initialize` |
| `ceremony status` | `Status` | `0x02` | `ceremony:read` | `ceremony:status` |
| `ceremony claim-cert begin` | `ClaimCertBegin` | `0x03` | `ceremony:write` | `ceremony:claim_cert` |
| `ceremony claim-cert complete` | `ClaimCertComplete` | `0x04` | `ceremony:write` | `ceremony:claim_cert` |
| `ceremony claim-share begin` | `ClaimShareBegin` | `0x05` | `ceremony:write` | `ceremony:claim_share_begin` |
| `ceremony claim-share complete` | `ClaimShareComplete` | `0x07` | `ceremony:write` | `ceremony:claim_share_complete` |
| `ceremony sign-csr` | `SignCSR` | `0x06` | `ceremony:write` | `ceremony:sign_csr` |

gRPC checks a per-action scope (`pkg/api/grpc/method_permissions.go`), and the
daemon REST `/api/v1/ceremony` routes check the same scope as their RPC
(`catalogRouteRPCs`, [`docs/daemon/api.md`](../daemon/api.md)); QUIC
(`pkg/api/quic/opcode_permissions.go`) and MCP (`pkg/api/mcp/tool_permissions.go`) check
`ceremony:read` / `ceremony:write`.

`init` and `status` are scoped, not pre-auth. First boot has no token to present,
so it runs over the Unix socket (local, not token-gated) or the pre-auth
`POST /init` REST route. On gRPC (TCP), daemon REST, QUIC and MCP an
unauthenticated `init` would let a remote caller seize an uninitialized
platform, so those transports require a scope: `ceremony:initialize` on gRPC
and REST, `ceremony:write` on QUIC and MCP. A token without the scope is refused
(`PermissionDenied` / REST 403 / `StatusPermissionDenied`; no credential on REST
is 401), and so is a QUIC caller with no
principal; under mTLS the client certificate is the principal and holds every
scope ([`docs/daemon/api.md`](../daemon/api.md) §5). Scopes are minted by the broker
from the subject's IAM permissions, so a role gains `ceremony:read` /
`ceremony:write` by being granted those permissions.

## Related

- [`docs/daemon/cli.md`](../daemon/cli.md) §2 — root flags and CLI contexts
- [`docs/tenant/cli.md`](../tenant/cli.md) — `platformctl tenant barrier`
