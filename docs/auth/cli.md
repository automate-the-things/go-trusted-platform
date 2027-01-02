# Platform Authentication — CLI

> **Status: NORMATIVE** · Scope: `pkg/auth/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
> Code: `pkg/cli/commands/canonical_auth.go` (`auth`, `credential`), `pkg/cli/commands/admin/` (`admin`), `pkg/cli/commands/fido2/` (`fido2`) and `pkg/cli/commands/piv/` (`piv`).

---

## 1. Three command groups

```
platformctl auth          User authentication and N-factor management
platformctl credential    Post-init credential operations (submit, list, rotate)
platformctl admin         System administrator identity claim (see §3b)
```

Two device command groups have their own chapters below:
[`platformctl fido2`](#platformctl-fido2) and [`platformctl piv`](#platformctl-piv).

`pkg/auth` itself has **no CLI**: it is a library called by the daemon, the
proxy, the REST API and the SDN gateway, not a command.

### Global flags

The `platformctl` persistent flags (`pkg/cli/commands/root.go`) apply. Precedence
is **flag > environment > config file > built-in default**.

| Flag | Short | Default | Environment | Meaning |
|---|---|---|---|---|
| `--config` | `-c` | platform default config path | `PLATFORMCTL_CONFIG` | Config file |
| `--context` | | current-context | `PLATFORMCTL_CONTEXT` | Named context to use |
| `--transport` | | from context | `PLATFORMCTL_TRANSPORT` | `unix`, `grpc`, `rest`, `quic`, `mcp`, `embedded` |
| `--server` | | from context | `PLATFORMCTL_SERVER` | Server address; implies a remote context |
| `--server-name` | | | `PLATFORMCTL_SERVER_NAME` | TLS SNI / certificate verification hostname |
| `--output` | `-o` | `table` | `PLATFORMCTL_OUTPUT` | `table`, `json`, `yaml` |
| `--verbose` | `-v` | `false` | | Verbose output |
| `--no-color` | | `false` | `NO_COLOR` | Disable coloured output |

**`--output` does not change the output of these groups.** An invalid value is
refused, but the handlers print tab-separated or key-value text to stdout
whatever the format.

### Which verbs work without a server

**None** of the `auth` verbs. Each dials **go-quicbaas**, not platformd. The address is
resolved as:

1. `PLATFORMCTL_QUICBAAS_ADDR` if set.
2. Otherwise from the active CLI context:
   - **local** — the context's `quicbaas_addr`, by default `/run/quicbaas.sock`.
   - **remote** — the context's configured server. A remote context with no
     server is an error.
   - **embedded** — an error: *"auth: embedded context cannot dial quicbaas
     (set PLATFORMCTL_QUICBAAS_ADDR)"*

The transport follows from the address, not from `--transport`: an address that
ends in `.sock` uses the Unix socket, one that starts with `http://` or
`https://` uses REST, and any other uses gRPC. Only the server address is taken
from the context: `auth` does not read the context's `quicbaas_addr`, CA, client
certificate or server name.

Every transport needs TLS, the Unix socket included. The files come from the
active context: `quicbaas_ca_cert`, `quicbaas_client_cert` and
`quicbaas_client_key` for a **local** one, `ca_cert`, `client_cert` and
`client_key` for a **remote** one. The CA alone is enough to connect.

`auth` has no in-process path. The `credential` verbs contact no server (§4).
The `admin` verbs call platformd over REST (§3b).

---

## 2. `platformctl auth login`

Authenticate using one of the enrolled factors and obtain a session token.

Takes no positional arguments (`cobra.NoArgs`).

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--method` | string | `""` (auto-discover) | `mtls`, `fido2`, or `piv` |
| `--factor` | string | `""` | Accepted and not used: the login does not send it, so it does not pin a factor |
| `--username` | string | `""` | Username sent as a hint, and shown when the server returns no identity |
| `--tenant` | string | `""` | Tenant ID the login runs in; **required** for `--method fido2` |
| `--client-cert` | string | `""` (env `PLATFORMCTL_CLIENT_CERT`) | Client certificate PEM path (`--method mtls`); see the search order below |
| `--device` | string | `""` | Path of the local FIDO2 authenticator (`--method fido2`); required when more than one is connected |
| `--rp-id` | string | `""` | Accepted and not used: the server's login options name the relying party |
| `--reader` | string | `""` (`software`) | Name of the PIV **backend** (`--method piv`), not a PC/SC reader. The certificate is read from the server's backend of that name; the login challenge is signed by the backend of the same name inside the `platformctl` process |
| `--slot` | string | `9a` | PIV slot id (`--method piv`) |
| `--pin` | string | `""` (env `PLATFORMCTL_USER_PIN`) | PIV User PIN (`--method piv`) |
| `--save-token` | bool | `false` | Persist the issued token to `--token-path` |
| `--token-path` | string | `""` (env `PLATFORMCTL_TOKEN_PATH`) | Where to write the token; defaults to `~/.platformctl/session.token` |

When `--method` is omitted the CLI looks for a method:

1. a client certificate — `--client-cert`, else `PLATFORMCTL_CLIENT_CERT`,
   `XKMSCTL_CLIENT_CERT`, `QUICBAAS_CLIENT_CERT`, `QRDB_CLIENT_CERT`, else
   `~/.platformctl/admin.pem`, else `~/.config/platformctl/admin.pem`. The first
   file that exists selects `mtls`. When `--client-cert` or
   `PLATFORMCTL_CLIENT_CERT` names a file that does not exist, the later places
   are not searched;
2. otherwise an attached FIDO2 authenticator, and a certificate in the PIV slot.
   One of the two is selected. When both are present the login fails and asks
   for `--method`; when neither is, it fails with *"no auth method available"*.
   A security-key login chosen this way needs `--tenant` too.

`--method mtls` searches for its certificate in the same order.

```bash
# mTLS with an explicit certificate
platformctl auth login --method mtls --client-cert ./client.pem --save-token

# FIDO2, naming one of several connected authenticators
platformctl auth login --method fido2 --tenant acme --device /dev/hidraw3

# PIV, PIN from the environment rather than the command line
PLATFORMCTL_USER_PIN=REPLACE_WITH_PIN \
  platformctl auth login --method piv --reader pkcs11 --slot 9a
```

Output (stdout, plain text):

```
User:       alice (alice)
Token:      <session token>
Issued At:  2026-12-23T12:00:00Z
Expires At: 2026-12-23T20:00:00Z
Token saved to /home/<user>/.platformctl/session.token
```

Both names on the `User` line are the subject that the server returned. The
token file is written with mode 0600; a directory made for it has mode 0700.

**The token is printed to stdout.** Redirect it, or use `--save-token` and read
the file — do not leave it in a scrollback buffer on a shared terminal.

**Do not pass `--pin` as a literal argument in an interactive shell.** It lands
in the process table and in shell history. Use `PLATFORMCTL_USER_PIN`.

The login is vendor-agnostic: one code path authenticates a YubiKey, a SoloKey,
a Nitrokey, TouchID, Windows Hello, and any other CTAP2 / PIV-compliant device.

---

## 3. `platformctl auth factor`

Manages the factors enrolled for a user.

### `auth factor list`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--user` | string | `""` | Filter by user/subject (admin). Sent as given: unlike `add`, a name is not resolved to the user's id first |

```bash
platformctl auth factor list
platformctl auth factor list --user alice
```

Output is tab-separated with a header row:
`ID  TYPE  USER  TENANT  ENROLLED  REVOKED`. Timestamps are RFC 3339; an
un-revoked factor shows `-`. With no enrolments it prints
`(no enrolled factors)`. `--output json` and `--output yaml` print the list with
its `total`; `add` and `rotate` print the new enrollment in those formats.

### `auth factor add`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--type` | string | `""` | `mtls` or `piv` (**required**). `fido2` is refused, see below |
| `--label` | string | `""` | Human-readable label (**required**) |
| `--user` | string | `""` | Username or subject. A name is resolved to the user's id; empty leaves the user to the server |
| `--tenant` | string | `""` | Tenant ID (optional) |
| `--cert` | string | `""` | Certificate PEM path (`--type mtls`, **required** there) |
| `--device` | string | `""` | Accepted and not used, because `fido2` is refused |
| `--reader` | string | `""` (`software`) | Name of the PIV backend on the server (`--type piv`) |
| `--slot` | string | `9a` | PIV slot id (`--type piv`) |

```bash
platformctl auth factor add --type mtls --label "laptop-cert" --cert ./client.pem
platformctl auth factor add --type piv  --label "piv-badge" --reader pkcs11 --slot 9a
```

```
Enrollment ID: 01HQ9ABCDEF
Type:          mtls
User:          alice
Tenant:        platform
Enrolled At:   2026-12-23T12:00:00Z
Label:         laptop-cert
```

The `Tenant` line is left out when the server returns none.

`--type`, `--label` and `--cert` are checked before anything is sent: an unknown
type, an empty label and a missing certificate path each fail with their own
error.

**A FIDO2 factor is not enrolled here.** The WebAuthn registration ceremony
enrolls it, so `--type fido2` returns *"FIDO2 factors are enrolled by the
WebAuthn registration ceremony; use the platform WebAuthn registration flow"*.

### `auth factor remove <factor-id>`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--force` | bool | `false` | Allow removing the **last** factor (admin) |

```bash
platformctl auth factor remove 01HQ8RJ4XYZ
```

Prints `OK`. Omitting the positional id returns
`authsvc.ErrMissingFactorID{Op: "auth factor remove"}`.

**Removing your last factor locks you out**, so it needs `--force`.

### `auth factor rotate <factor-id>`

Takes the same flags as `add`, with the same checks. They describe the **new**
factor, so a rotation to `fido2` is refused in the same way.

```bash
platformctl auth factor rotate 01HQ8RJ4XYZ --type mtls --label "laptop-cert-v2" --cert ./client-v2.pem
```

Output names both ids:

```
Old factor revoked: 01HQ8RJ4XYZ
New enrollment ID:  01HQ9ABCDEF
Type:               mtls
```

The server replaces the old factor in one transaction.

### `auth factor relabel <factor-id>`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--label` | string | `""` | New human-readable label (**required**) |

```bash
platformctl auth factor relabel 01HQ8RJ4XYZ --label "yubikey-5c-drawer"
```

Prints `OK`.

---

## 3b. `platformctl admin`

> Architecture: [architecture.md §6b](architecture.md) · API: [api.md §2b](api.md).

Unlike `auth`, this group dials **platformd's REST API**, not go-quicbaas: the
claim ceremony is a platform-owned trust boundary (architecture.md §6b.4).
Neither verb needs a session — that is the point of the ceremony. Over
`https://` the client asks for TLS 1.3, and each request times out after 30
seconds.

```
platformctl admin claim          Prove possession of the first-boot admin credential
platformctl admin claim-status   Report whether this node's admin identity is claimed
```

### Flags (both verbs)

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--api` | string | active context's server, else `https://127.0.0.1:8443` | Platform REST endpoint serving the ceremony |
| `--bundle` | string | `/var/lib/trusted-platform/quicbaas/admin` | Directory holding `admin.crt` and `admin.key` |
| `--ca` | string | active context's CA, else the host trust store | PEM bundle the platform's TLS certificate must chain to |

`claim` takes one more:

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--console` | string | the resolved `--api` | Console base URL printed in the finish instructions |

**The endpoint and its TLS settings come from the active context when the
flags are unset**, so `platformctl admin claim` reaches the node every other
`platformctl` command reaches — including the context's `server_name`
override, which is applied as the SNI and certificate-verification hostname.
An explicit flag always wins, so the ceremony can be run against a node the
operator has no context for without creating one first.

The context contributes its **address and TLS settings, not its transport**.
The ceremony is REST-only by construction: its routes run before any session
exists, so there is nothing for the session-bearing SDK client to carry
([api.md §2b](api.md)). A local context — whose daemon is on this host —
resolves to the loopback default. So does a context that cannot be resolved, for
example a `--context` name that does not exist: the command does not report it.

A remote context whose `server` is **not** an `http://` or `https://` URL is
**refused, not guessed at**:

```
admin: the active context's server "cp.example.com:10443" is not an http://
or https:// endpoint, and the claim ceremony is REST-only; pass --api with
the node's REST endpoint
```

A server that does not begin with `http://` or `https://` is a gRPC address.
Adding a scheme and an assumed REST port to it could reach a *different service*
on that host, and the ceremony hands a claim token to whatever answers. Pass `--api` explicitly; the context still supplies
the CA and server-name settings it holds.

There is deliberately **no `--insecure`**. The ceremony hands a claim token to
whatever answers, so an unauthenticated server would be handed the operator's
proof.

### `platformctl admin claim`

Run it on the node, as a user who can read the bundle (mode 0600, root):

```console
# platformctl admin claim
Possession of the first-boot admin credential confirmed.

  identity:    admin (subject admin)
  tenant:      system
  claim token: 9ir7Yb...
  expires:     2026-09-01 18:12:00 UTC

Finish the ceremony in the console within the window above:

  1. open https://127.0.0.1:8443/setup/admin-claim
  2. paste the claim token
  3. register your passkey when the browser prompts
...
```

It checks status first, so an operator on an already-claimed node gets a clear
answer instead of a rejected proof.

### `platformctl admin claim-status`

```console
$ platformctl admin claim-status --api https://cp.example.com:8443
admin identity: admin
tenant:         system
state:          unclaimed
```

### Exit conditions

| Condition | Error |
|---|---|
| `admin.crt`, `admin.key` or the `--ca` file cannot be read, or cannot be parsed | `admin: cannot read "<path>": <cause>` |
| `admin.crt` or the `--ca` file holds no usable PEM certificate | `admin: "<path>" is not usable credential material` |
| `admin.key` cannot be held in protected memory | `admin: cannot hold the admin key in protected memory (check RLIMIT_MEMLOCK): <cause>` |
| The active context's server is not an `http://` or `https://` URL | see above |
| Platform API unreachable | `admin: cannot reach the platform API at <endpoint>: <cause>` |
| Proof rejected, or ceremony already closed | `admin: the platform refused the claim (HTTP 403): <reason>` |
| Too many claims are open at once | the same text with `HTTP 429` |
| The node runs in a multi-instance deployment, which the ceremony does not support | the same text with `HTTP 501` |
| Any other answer that is not a success | the same text with the status the platform sent |
| Node already claimed | `admin: "admin" has already been claimed; to re-run the ceremony (for example after losing the enrolled authenticator) remove its remaining auth factor through an authenticated admin session first` |

---

## 4. `platformctl credential`

```
platformctl credential submit
platformctl credential list
platformctl credential rotate
```

**All three are unimplemented stubs.** Each takes no flags, accepts any
arguments and returns `PendingCredentialBackendError`:

```
<verb> is not yet wired to the SDK CredentialService
```

for example `credential submit is not yet wired to the SDK CredentialService`.

There is no `retrieve`, `versions`, `delete` or `gc` verb.

---

## 5. Exit codes and output

| Situation | Behaviour |
|---|---|
| Success | Exit `0`, plain text on stdout |
| Any error | Exit code `1`; `Error: <message>` on stderr, with no usage text |
| Missing positional factor id | `ErrMissingFactorID`, before anything is dialled |
| Unimplemented `credential` verb | `PendingCredentialBackendError` |

Scripts must parse the text, or use the [SDK](engineering.md).

---

## `platformctl fido2`

The `platformctl fido2` command reference, wire mapping and scopes.

FIDO2 authenticator device operations and WebAuthn register / authenticate.

All subcommands route through `platform.Client.FIDO2()` and the platform SDK
FIDO2 service adapter. The platform repo does not implement FIDO2 CTAP2 or
WebAuthn logic locally. Runtime WebAuthn/FIDO2 ceremony support belongs behind
`quicbaas.SDK().Security().Auth().FIDO2()` in the composed SDK.

`platformd serve` leaves the daemon FIDO2 backend unwired. The SDK exposes the
WebAuthn ceremony surface and client-local device discovery, but not the daemon
backend shape these platform transports use (`ListDevices`, `WaitDevice`,
`Info`, `Register`, `Authenticate`). Every FIDO2 transport therefore returns the
typed `fido2: backend not configured` error.

The `quicbaas/sdk/go/xkms/fido2` re-export remains valid for the initramfs
carve-out and LUKS-specific flows that run before the runtime SDK is available.
It is not used by the long-running daemon FIDO2 service.

The subcommands honor the [global flags](../daemon/cli.md) `--config`,
`--context`, `--transport`, `--server`, `--output`.

FIDO2 keyslots of a LUKS volume are managed with `platformctl luks`
([`docs/luks/cli.md`](../luks/cli.md)).

### Subcommands

#### `fido2 list-devices`

Enumerate attached FIDO2 authenticators. No flags of its own.

```
platformctl fido2 list-devices
```

#### `fido2 wait-device`

Block until a FIDO2 device is detected. Useful in scripts.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--timeout` | int32 | `0` | Seconds to wait; `0` waits without limit, a negative value is refused |

```
platformctl fido2 wait-device            # wait indefinitely
platformctl fido2 wait-device --timeout 10   # 10 seconds max
```

#### `fido2 info`

Show device-level capability profile for a single authenticator.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--device` | string | _(required)_ | Device ID from `list-devices` |

```
platformctl fido2 info --device <device-id>
```

Fields include AAGUID, firmware version, CTAP2 extensions, and option
booleans (`rk`, `uv`, `clientPin`, ...).

#### `fido2 register`

Register a new WebAuthn credential for a user.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--username` | string | _(required)_ | User the credential belongs to |
| `--role` | string | _(empty)_ | `so`, `admin` or `user` |
| `--require-pin` | bool | `false` | Require the authenticator PIN |
| `--require-uv` | bool | `false` | Require user verification |
| `--rp-id` | string | _(empty)_ | WebAuthn relying party ID |

```
platformctl fido2 register \
    --username alice \
    --role admin \
    --require-uv \
    --rp-id platform.example.com
```

`--role` is optional; when supplied it binds the new credential to a
ceremony role (`so`, `admin`, `user`) for later use by `ceremony
claim-cert`.

The command prints the new credential's hex-encoded id. platformd stores no
FIDO2 credential: with the backend unwired (above), `platformd serve` answers
`fido2: backend not configured`.

#### `fido2 authenticate`

Test an authentication ceremony against a registered credential.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--credential-id` | string | _(required)_ | Credential ID in hexadecimal |

```
platformctl fido2 authenticate --credential-id <hex credID from register>
```

The id is the hex string `fido2 register` printed. Like every FIDO2 call,
`platformd serve` answers it with `fido2: backend not configured` while
the backend is unwired.

### Exit codes

Non-zero on any SDK error. Typed command-surface errors live in
`sdk/go/services/fido2/errors.go`; backend errors propagate through the
selected platform SDK transport.

### Wire surface

Every CLI subcommand maps 1:1 to the FIDO2 service client exposed by
`platform.Client.FIDO2()` and is reachable over every platform transport
(REST, gRPC, QUIC, MCP, Unix, embedded).

| Subcommand | Platform SDK call | REST endpoint | MCP tool |
|------------|-------------------|---------------|----------|
| `fido2 list-devices` | `Client.FIDO2().ListDevices` | `GET /api/v1/fido2/devices` | `platform_fido2_list_devices` |
| `fido2 wait-device` | `Client.FIDO2().WaitDevice` | `GET /api/v1/fido2/devices/wait?timeout_seconds=…` | `platform_fido2_wait_device` |
| `fido2 info` | `Client.FIDO2().Info` | `GET /api/v1/fido2/devices/{device}` | `platform_fido2_info` |
| `fido2 register` | `Client.FIDO2().Register` | `POST /api/v1/fido2/register` | `platform_fido2_register` |
| `fido2 authenticate` | `Client.FIDO2().Authenticate` | `POST /api/v1/fido2/authenticate` | `platform_fido2_authenticate` |

#### Transports and scopes

The SDK client for each transport is tested against the daemon's real handlers.
QUIC uses category opcode `0x9D` with the sub-opcode in `payload[0]`.
The embedded transport dispatches every RPC in-process through
`ServiceRegistry.FIDO2`.

| Subcommand | gRPC method (`platform.v1.FIDO2Service`) | QUIC sub-opcode | Scope |
|------------|------------------------------------------|-----------------|-------|
| `fido2 list-devices` | `ListDevices` | `0x01` | `fido2:read` |
| `fido2 wait-device` | `WaitDevice` | `0x02` | `fido2:read` |
| `fido2 info` | `Info` | `0x03` | `fido2:read` |
| `fido2 register` | `Register` | `0x04` | `fido2:write` |
| `fido2 authenticate` | `Authenticate` | `0x05` | `fido2:write` |

gRPC (TCP), REST, QUIC and MCP refuse a token that lacks the scope (`PermissionDenied`
/ REST 403 / `StatusPermissionDenied`). QUIC refuses a caller with no principal the same
way; under mTLS the client certificate is the principal and holds every scope
([`docs/daemon/api.md`](../daemon/api.md) §5). The Unix socket is local and not
token-gated. Scopes are minted by the broker from the subject's IAM
permissions, so a role gains `fido2:read` / `fido2:write` by being
granted those permissions.

---

## `platformctl piv`

The `platformctl piv` command reference, wire mapping and scopes.

PIV (Personal Identity Verification, NIST SP 800-73-4) smartcard operations.

Routes through `platform.Client.PIV()` and the platform SDK PIV service
adapter. The device implementation remains in the composed security stack.
The platform's only PIV code is the backend adapter
`pkg/app/backends/piv.go` (`PIVBackend`), which delegates every call to the
go-xkms PIV manager through the SDK re-export; it never imports
`go-xkms/pkg/piv` directly, and nothing in the daemon constructs it (see below).

**platformd does not wire a PIV backend**, so every subcommand, `import`
included, answers `piv: backend not configured` (`ErrPIVNotConfigured`). The
backend needs a go-xkms PIV manager initialized with a slot certificate store,
and `WireSDKBackends` (`pkg/app/backends/sdk_wiring.go`) constructs none.

The subcommands honor the [global flags](../daemon/cli.md) `--config`,
`--context`, `--transport`, `--server`, `--output`.

### Slot reference (NIST SP 800-73-4)

| Slot | Purpose |
|------|---------|
| `9a` | PIV Authentication |
| `9c` | Digital Signature |
| `9d` | Key Management |
| `9e` | Card Authentication |
| `F9` | Attestation (vendor-specific) |
| `82`-`95` | Retired Key Management |

### Subcommands

#### `piv list-devices`

Enumerate attached PIV devices. No flags of its own.

```
platformctl piv list-devices
```

#### `piv list-slots`

List the slots on a specific device.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--device` | string | _(required)_ | Device ID from `list-devices` |

```
platformctl piv list-slots --device <device-id>
```

#### `piv info`

Inspect one slot. The answer has a field for the public key (PEM) and one for
the certificate (PEM). `PIVBackend` fills only the certificate, when the slot
holds one.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--slot` | string | _(required)_ | Slot ID |
| `--device` | string | _(empty)_ | Device ID from `list-devices` |

```
platformctl piv info --slot 9a
platformctl piv info --slot 82 --device <device-id>
```

#### `piv generate`

Generate a fresh key in a slot. Private key never leaves the device.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--slot` | string | _(required)_ | Slot ID |
| `--algorithm` | string | _(required)_ | `rsa`, `ecdsa` or `ed25519` |
| `--pin` | string | _(required)_ | User PIN |

```
platformctl piv generate --slot 9c --algorithm ecdsa --pin <pin>
```

| `--algorithm` | Notes |
|---------------|-------|
| `rsa` | `PIVBackend` asks for RSA 2048 |
| `ecdsa` | `PIVBackend` asks for ECDSA P-256 |
| `ed25519` | Ed25519 (not all devices) |

#### `piv import`

**Unsupported.** `PIVBackend.Import` returns `ErrPIVKeyImportUnsupported` and
writes nothing, because the SDK re-exports no PIV private-key import. While no
backend is wired, platformd answers `piv: backend not configured` before it
gets there. Use `generate` instead.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--slot` | string | _(required)_ | Slot ID |
| `--key-file` | string | _(required)_ | Path of the private key (PEM) |
| `--pin` | string | _(required)_ | User PIN |

```
platformctl piv import --slot 82 --key-file ./key.pem --pin <pin>   # error
```

`ErrPIVKeyImportUnsupported` maps to REST `501 Not Implemented`, gRPC
`Unimplemented` (the Unix socket too: it carries gRPC), QUIC `StatusNotImplemented` and an MCP tool error.

#### `piv sign`

Sign a payload with the key in the specified slot.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--slot` | string | _(required)_ | Slot ID |
| `--input-file` | string | _(required)_ | File to sign |
| `--pin` | string | _(required)_ | User PIN |

```
platformctl piv sign --slot 9c --input-file ./data.bin --pin <pin>
```

#### `piv attest`

Produce an attestation certificate for the slot's key.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--slot` | string | _(required)_ | Slot ID |

```
platformctl piv attest --slot 9a
```

#### `piv reset`

Factory-reset a device. Destructive: all keys, certs, and slot
configuration are lost. Requires `--yes-i-understand` to confirm.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--device` | string | _(required)_ | Device ID from `list-devices` |
| `--yes-i-understand` | bool | `false` | Must be set, or the command refuses |

```
platformctl piv reset --device <device-id> --yes-i-understand
```

### Exit codes

Non-zero on any SDK error. Typed errors live in
`sdk/go/services/piv/errors.go`.

### Wire surface

Every CLI subcommand maps 1:1 to a REST endpoint, gRPC RPC, QUIC opcode,
and MCP tool. The CLI opens the selected platform SDK transport and dispatches
through the PIV service client exposed by `platform.Client.PIV()`.

| Subcommand | REST | MCP tool |
|------------|------|----------|
| `piv list-devices` | `GET /api/v1/piv/devices` | `platform_piv_list_devices` |
| `piv list-slots` | `GET /api/v1/piv/devices/{device}/slots` | `platform_piv_list_slots` |
| `piv info` | `GET /api/v1/piv/slots/{slot}` | `platform_piv_slot_info` |
| `piv generate` | `POST /api/v1/piv/slots/{slot}/generate` | `platform_piv_generate` |
| `piv import` | `POST /api/v1/piv/slots/{slot}/import` | `platform_piv_import` |
| `piv sign` | `POST /api/v1/piv/slots/{slot}/sign` | `platform_piv_sign` |
| `piv attest` | `POST /api/v1/piv/slots/{slot}/attest` | `platform_piv_attest` |
| `piv reset` | `POST /api/v1/piv/devices/{device}/reset` | `platform_piv_reset` |

MCP `platform_piv_sign` takes a base64-encoded payload and returns the
signature base64-encoded.

#### Transports and scopes

Every subcommand is served by the daemon over REST, gRPC, QUIC, MCP and the Unix
socket, and the SDK client for each transport is tested against the daemon's real
handlers. QUIC uses category opcode `0x9B` with the sub-opcode in `payload[0]`.
The embedded transport dispatches every RPC in-process through
`ServiceRegistry.PIV`.

The scope a subcommand needs is not the same on every transport: gRPC
(`pkg/api/grpc/method_permissions.go`), QUIC
(`pkg/api/quic/opcode_permissions.go`) and MCP (`pkg/api/mcp/tool_permissions.go`)
each keep their own table, and they differ for `sign` and `reset`. REST checks
the scope of the matching gRPC method.

| Subcommand | gRPC method (`platform.v1.PIVService`) | QUIC sub-opcode | gRPC / REST scope | QUIC scope | MCP scope |
|------------|----------------------------------------|-----------------|------------|------------|-----------|
| `piv list-devices` | `ListDevices` | `0x01` | `piv:read` | `piv:read` | `piv:read` |
| `piv list-slots` | `ListSlots` | `0x02` | `piv:read` | `piv:read` | `piv:read` |
| `piv info` | `SlotInfo` | `0x03` | `piv:read` | `piv:read` | `piv:read` |
| `piv generate` | `Generate` | `0x04` | `piv:write` | `piv:write` | `piv:write` |
| `piv import` | `Import` | `0x05` | `piv:write` | `piv:write` | `piv:write` |
| `piv sign` | `Sign` | `0x06` | `piv:use` | `piv:write` | `piv:write` |
| `piv attest` | `Attest` | `0x07` | `piv:read` | `piv:read` | `piv:read` |
| `piv reset` | `Reset` | `0x08` | `piv:delete` | `piv:delete` | `piv:write` |

gRPC (TCP), REST, QUIC and MCP refuse a token that lacks the scope (`PermissionDenied`
/ REST 403 / `StatusPermissionDenied`). QUIC refuses a caller with no principal the same
way; under mTLS the client certificate is the principal and holds every scope
([`docs/daemon/api.md`](../daemon/api.md) §5). The Unix socket is local and not
token-gated. Scopes are minted by the broker from the subject's IAM
permissions, so a role gains a PIV scope by being granted that permission. A
role that runs every subcommand on every transport needs `piv:read`,
`piv:write`, `piv:use` and `piv:delete`.

---

## 6. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/daemon/cli.md`](../daemon/cli.md) §2 — the persistent flag set
- [`docs/iam/cli.md`](../iam/cli.md) — user, group, role and policy verbs
