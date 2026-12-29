# Configuration Secret Resolution — Architecture

> **Status: NORMATIVE** · Scope: `pkg/config/secrets/`, `pkg/bootstrap/`, `pkg/app/secrets*.go` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. The problem

A platform node's configuration file names a dozen credentials: TPM
authorization values, CA key passwords, BMC account passwords, switch SSH
passwords, web-service key passwords. Every one of them has to reach the process
before it initialises anything — the TPM hierarchy auth is needed before
`InitTPM`, the CA key password before CA init.

Putting those values in the file means the file cannot be version-controlled,
cannot be templated, and cannot be shipped in an installer image. Fetching them
all by hand at boot means every service grows its own credential-loading code.

## 2. The shape chosen

**A configuration value may be a URI instead of a literal.** At bootstrap, a
single reflective walk over the in-memory config struct replaces every secret
URI with its resolved plaintext, in place, before any service reads it.

```
platform.yaml                 resolution                    in-memory config
+--------------------+      +------------------+      +--------------------+
| bmc:               |      | ResolverRegistry |      | bmc:               |
|   password:        | ---> |  kms://          | ---> |   password: <bytes>|
|     "kms://..."    |      |  idevid://       |      |                    |
| platform:          |      |  file://         |      | platform:          |
|   so-pin:          | ---> |  dynamic://      | ---> |   so-pin: <bytes>  |
|     "kms://..."    |      |  xkms://         |      |                    |
+--------------------+      +------------------+      +--------------------+
                                     |
                              ConfigProcessor
                              (fail-closed)
```

Three properties define the design:

1. **Scheme-routed.** The URI scheme selects the resolver. Adding a source means
   adding a resolver, not touching the walker.
2. **Fail-closed.** `ProcessSecrets` constructs the processor with
   `quicbaassecret.WithFailClosed()` unconditionally. A URI that a registered
   resolver claims and cannot resolve aborts startup. URIs of a scheme with no
   registered resolver are outside the walk (§5.3).
3. **The SPI is not ours.** The resolver interface, the registry and the config
   walker are `go-quicbaas/sdk/go/secret` types. This repository contributes
   *resolvers*, plus the platform-specific glue that builds the registry.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **A platform-wide AES-256-GCM config-encryption scheme** | One wrapping key shared by every node means compromising it exposes every secret on every node. `kms://` keeps secrets in the store and `idevid://` binds them to one device. |
| **Leave an unresolved URI as a literal string** | It reaches the TPM as a `TPM2B_AUTH` and fails with `TPM_RC_SIZE`, or reaches the BMC as a password and fails as an auth error — both cryptic, both after partial initialisation. `WithFailClosed` turns it into one clear startup refusal. |
| **Resolve lazily, at first use** | Then a bad reference surfaces during an operation instead of at boot, and every consumer needs resolution logic. One walk, once, before anything starts. |
| **Write our own resolver registry and config walker** | go-qrdb owns that SPI and go-quicbaas exports it. `pkg/bootstrap/secrets.go` says so outright: *"Secret resolution and config walking are delegated to the unified qrdb-SDK ResolverRegistry / ConfigProcessor."* |
| **Silently skip `kms://` when the KMS is unreachable** | `kmsNotAvailableResolver` exists precisely to prevent that: in standalone mode with `local-kms: true`, every `kms://` URI resolves to `ErrSecretsServiceNotAvailableButKMSRequired`. Loud failure over quiet literal. |
| **Enable `file://` by default** | It reads plaintext secret bytes off local disk. It is opt-in (`secrets.file`), off by default, and documented as an airgap/dev/recovery escape hatch only. |
| **Base64-decode or trim `file://` contents** | The operator controls the exact on-disk representation. The file's bytes *are* the secret. An empty file is `ErrFileEmpty`, not an empty secret. |
| **Rotate `idevid://` values in place** | The blob is RSA-OAEP-encrypted to a `FixedTPM` IDevID key. There is no rotation; changing the value means re-provisioning the node. That is the cost of binding a secret to one chip. |

## 3. Component boundaries

| Piece | Location | Owner |
|---|---|---|
| **`SecretResolver` interface, `SecretValue`, `ResolverRegistry`, `ConfigProcessor`, `ProcessResult`, `WithFailClosed`** | `go-quicbaas/sdk/go/secret` | **not this repo** |
| **`kms://`, `remote-kms://`, `credential://` resolvers; `EnsureSecret` semantics** | go-qrdb, composed by go-quicbaas; obtained via `sdkClient.Security().SecretResolver()` | **not this repo** |
| **The secret store itself** | go-quicbaas `SecretsService`, reached through `App.Secrets()` — [`docs/kms/`](../kms/) | **not this repo** |
| URI scheme and strategy constants, `IsSecretURI`, `ExpandShortKMSPath` | `pkg/bootstrap/secrets.go` | this repo |
| `idevid://` resolver | `pkg/config/secrets/idevid_resolver.go` | this repo |
| `file://` resolver | `pkg/config/secrets/file_resolver.go` | this repo |
| `dynamic://` resolver | `pkg/app/secrets_resolvers.go` | this repo |
| `xkms://` resolver | `pkg/app/secrets_resolvers.go` | this repo |
| Registry assembly, `SecretsConfig`, `ProcessSecrets` | `pkg/app/secrets.go` | this repo |
| TPM-backed decrypter for `idevid://` | `pkg/app/secrets.go` (`tpmDecrypter`, `getIDevIDDecrypter`) | this repo |
| Atomic config-file rewriting and backup | `pkg/bootstrap/config_writer.go` | this repo |
| `platformctl bootstrap secrets` | `pkg/cli/commands/bootstrap/secrets*.go` | this repo |
| **IDevID key material and RSA decryption** | The node's TPM via go-xkms — [`docs/tpm/`](../tpm/) | **not this repo** |

The SDK surface consumed is `go-quicbaas/sdk/go/secret` plus
`sdkClient.Security()`.

## 4. Data flow

### Bootstrap

`Init` in `pkg/app/app.go`, in order:

1. `initNetworkAndStores()`: the `SecretsService` must exist before `kms://`
   can resolve.
2. `ProvisionSecureBootKeys(ctx)` and `ProvisionNTSKeys(ctx)`: the Secure Boot
   PK/KEK/DB material and the NTS keys are created first, because their `kms://`
   references carry no `?ensure=true` (they are keypairs and certificates, not
   random bytes). Nothing else would create them, and the walk below would abort
   with "secret not found".
3. `ConsumeSOPINHandoff(ctx)`: the SO PIN that first boot took TPM ownership
   with is stored at its `kms://` path, so the walk returns that PIN instead of
   generating another.
4. **If `SecretsConfig != nil && SecretsConfig.Enabled`:**
   `ProcessSecrets(ctx, cfg)`:
   - `SetupSecretResolvers` builds the registry (below).
   - `quicbaassecret.NewConfigProcessor(registry, WithFailClosed())`.
   - `processor.Process(ctx, app)` walks the `*App` struct reflectively and
     replaces secret-URI string fields in place. The SDN IPAM backend name is
     kept out of the walk (`holdSDNIPAMBackend`).
   - On failure, every unresolved field and every resolution error is logged
     individually before returning, so the operator learns *which* of dozens
     of `kms://` references blocked startup, not just that one did.
5. Startup aborts if any field failed.
6. `validateSDNBackend`, `initBarrier`, SDN, DNS and NTP start, `ParsePINs()`,
   `InitTPM()` and `InitPlatformKeyStore()`, all reading resolved values.

The order matters: the PINs used for TPM hierarchy auth must be stable before
`ParsePINs()` / `InitTPM()`.

### Registry assembly (`SetupSecretResolvers`)

```
QuicBaaS SDK client present?
├── yes → base registry = sdkClient.Security().SecretResolver()
│          (already carries credential://, kms://, remote-kms://)
└── no  → base registry = quicbaassecret.NewResolverRegistry()
           └── if cfg.LocalKMS: register kmsNotAvailableResolver
                                (every kms:// URI fails closed)

then, additively:
  cfg.Encrypted       → secrets.NewIDevIDResolver(tpmDecrypter, logger)
  cfg.File            → secrets.NewFileResolver(logger)
  cfg.DynamicSecrets  → NewDynamicSecretsResolver(sdkClient.Security().DynamicSecrets(), logger)
  cfg.XKMS            → NewXKMSSecretsResolver(&xkmsKMSClientAdapter{...}, logger)
```

Every one of the four additive registrations **logs a warning and skips** when
its dependency is missing: an IDevID decrypter that cannot be built, a nil
DynamicSecrets client, a nil KMS client. The walk recognises a string as a
secret URI only when a registered resolver claims it, so a skipped or disabled
resolver means its URIs are **not replaced and do not abort startup** (§5.3).

`env://` and `autogen://` have no resolver in either registry.

### Migration (operator-driven, CLI only)

`platformctl bootstrap secrets migrate` is a **separate, text-level** pipeline
that does not use the registry at all:

1. Read the YAML file as bytes; regex- and indentation-scan for `kms://`,
   `remote-kms://`, `env://`, `idevid://` and `file://` URIs. Other schemes are
   not seen.
2. Resolve `env://` and `file://` **only** ([cli.md](cli.md) §6).
3. Encrypt each value with `kmsClient.EncryptDomain`. The ciphertext is not
   kept and **nothing is written to the secret store**.
4. `ConfigWriter.Backup()`, then `UpdateSecretReferences` rewrites the YAML
   nodes to `kms://config/<path/with/slashes>` atomically (temp file → sync →
   rename), restoring from backup if the update fails. The scan records no list
   indexes, so a reference inside a YAML list stays as it was.
5. Verify that the key encrypts, then print a summary.

The new references resolve only once a secret has been stored under each path,
as raw bytes ([cli.md](cli.md) §5).

### What crosses a boundary

| Crossing | What crosses |
|---|---|
| Config file → memory | A URI (not a secret) |
| Node → go-quicbaas secret store | `kms://` path; the resolved bytes come back |
| Ciphertext → TPM | `idevid://` blob in, plaintext out; the private key never leaves the chip |
| Local disk → memory | `file://` — plaintext already on disk |
| Node → go-quicbaas DynamicSecrets | `dynamic://` role name; a leased credential comes back as JSON |

## 5. Trust boundaries

1. **A config file containing only URIs is not a secret.** That is the point —
   it can be templated, committed and shipped. **A config file containing a
   `file://` reference is still not a secret; the file it points at is.**

2. **`kms://` fails closed, in two ways.** With a QuicBaaS client, an
   unresolvable path errors from the real resolver. Without one and with
   `local-kms: true`, `kmsNotAvailableResolver` returns
   `ErrSecretsServiceNotAvailableButKMSRequired` for every `kms://` URI, so the
   URI string is not used as a password. After the walk,
   `assertNoUnresolvedKMSURI` also refuses an SO or user PIN that is still a
   `kms://` URI.

3. **Only registered schemes are resolved.** Enable the resolver of every scheme
   the file uses, and look for its warning in the startup log: a URI whose
   resolver is off or was skipped stays in the field as written. The `idevid://`
   resolver needs the TPM to be open before `InitTPM`, which on an ordinary start
   it is not; the log then says `idevid resolver enabled but IDevID decrypter not
   available`. Use `kms://` for any value that must resolve on every start.

4. **`idevid://` is bound to one TPM.** RSA-OAEP/SHA-256 to the node's IDevID
   certificate; the private key is `FixedTPM`. A blob copied to another node is
   undecryptable. There is no rotation — changing the value means
   re-provisioning.

5. **`file://` is plaintext on disk and is opt-in for that reason.** Off by
   default (`SecretsConfig.File` zero value). **Never enable it on a node that
   can reach a KMS.** The resolver's own doc comment says so.

6. **`dynamic://` returns a whole credential document, not a password.** The
   resolved value is JSON containing the credential ID, type, data map, lease ID
   and expiry. A config field assigned a `dynamic://` URI receives that JSON —
   which is almost never what a password field wants. Treat it as a structured
   value.

7. **`xkms://` returns key *metadata*, not key material, on its fallback path.**
   `resolveViaGetKey` marshals the whole `GetKeyResponse` to JSON and returns
   that as the secret value. Only `resolveViaUnseal` returns real plaintext, and
   only when the backend reports `CanSeal`. The adapter wired in never reports
   `CanSeal` (§7).

8. **TPM authorization values are capped at 32 bytes.** A `TPM2B_AUTH` is at most
   `sizeof(TPMU_HA)` — one digest, 32 bytes on a SHA-256 TPM. Every config field
   whose value becomes a TPM auth value must use `enc=raw`, not `enc=base64`
   (which yields 43 characters for `len=32` and is rejected with `TPM_RC_SIZE`).
   The trigger is `platform-policy: true`, **not** `store:` — a software-stored
   key with `platform-policy: true` still has its password sealed into a TPM
   keyed-hash object. Fields that are not TPM auth values keep `enc=base64`.

9. **A `kms://` path is used exactly as written.** `kms://bmc/password` reads the
   secret named `bmc/password`. The platform does not add the tenant or the node
   to it: `ExpandShortKMSPath` exists in `pkg/bootstrap` but nothing calls it.
   Nodes that share one secret store and one path share one secret, so give
   per-node secrets per-node paths.

10. **Migration touches your config file.** `secrets migrate` rewrites it in
   place and does not store the values it replaces (§4). It backs up first unless `--no-backup`, and restores on failure. Run
   `--dry-run` before the real thing.

11. **`--raw` and `--show-secrets` print plaintext.** `resolve --raw` does so in
    every output format, `verify --show-secrets` in JSON and YAML output. Both
    exist for debugging; without them no verb prints a full value.

12. **`ProcessSecrets` logs field *paths*, never values.** Do not add value
    logging to that path.

## 6. What this feature deliberately does not do

- **It does not store secrets.** The store is go-quicbaas's `SecretsService`;
  see [`docs/kms/`](../kms/).
- **It does not implement `kms://`, `remote-kms://` or `credential://`.** Those resolvers come from the go-quicbaas registry.
- **It does not implement the config walker or the registry.** Both are
  `go-quicbaas/sdk/go/secret` types.
- **It does not rotate anything.** Rotation is a KMS operation
  ([`docs/kms/`](../kms/)); `idevid://` has none at all.
- **It does not resolve secrets at runtime.** One reflective walk at bootstrap.
  A config reload does not re-resolve.
- **It does not expose any API.** No REST route, no gRPC service, no QUIC
  opcode, no MCP tool. [api.md](api.md).
- **It does not resolve `kms://`, `remote-kms://`, `idevid://`, `file://`,
  `dynamic://` or `xkms://` from `platformctl bootstrap secrets resolve` or
  `verify`.** Those two verbs resolve `env://` and nothing else. See
  [cli.md](cli.md) §6.

## 7. Known non-functional paths

| Path | State |
|---|---|
| `xkms://` | The adapter wired in `SetupSecretResolvers` is `xkmsKMSClientAdapter`, whose `CanSeal` always returns `false`, and whose `Unseal` and `GetKey` both return `ErrXKMSNotAvailable`. **Enabling `secrets.xkms` registers a resolver that cannot resolve anything**, so an `xkms://` URI then aborts startup. |
| `remote-kms://` | The resolver in the go-quicbaas registry is built with no remote client, so every `remote-kms://` URI aborts startup. `secrets.remote-kms` is not read. |
| `idevid://` on an ordinary start | The resolver is not registered, because the TPM opens after the walk (§5.3). |
| `platformctl bootstrap secrets resolve kms://...` | Returns `ErrSecretsNotImplemented` — *"secrets service is not yet implemented in the platform KMS"*. Only `env://` resolves. |
| `platformctl bootstrap secrets resolve idevid://...` / `remote-kms://...` | `ErrResolverNotAvailable` — the CLI has no TPM decrypter and no remote client. |
| `platformctl bootstrap secrets` scheme detection | `detectScheme` knows `kms://`, `remote-kms://`, `env://`, `idevid://` only. `file://` is handled by an extra `detectSchemeWithFile` in the migrate path; `dynamic://` and `xkms://` are unknown to the CLI entirely. `resolve` reports `unknown or missing scheme` for all three; `status` and `verify` pass over them without a message. |
| `isResolverAvailable` | Hard-codes `true` for `kms`, `env`, `autogen`, `remote-kms`, `encrypted` and `false` otherwise. `detectScheme` names the IDevID scheme `idevid`, so `idevid://` references are reported as unavailable. `secrets status` availability output is advisory, not measured. |

## 8. Related

- [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/kms/`](../kms/) — the secret store the `kms://` scheme reads
- [`docs/tpm/`](../tpm/) — IDevID and TPM authorization values
- [`docs/provisioning/`](../provisioning/) — how secrets reach a node being installed
- [`docs/bootstrap/`](../bootstrap/) — the wider bootstrap sequence
