# Platform Authentication — CLI

> **Status: NORMATIVE** · Scope: `pkg/auth/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
> Code: `pkg/cli/commands/canonical_auth.go` (`auth`, `credential`) and `pkg/cli/commands/admin/` (`admin`).

---

## 1. Three command groups

```
platformctl auth          User authentication and N-factor management
platformctl credential    Post-init credential operations (submit, list, rotate)
platformctl admin         System administrator identity claim (see §3b)
```

`pkg/auth` itself has **no CLI**: it is a library called by the daemon and the
proxy, not a command.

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
   - **local** — `/run/quicbaas.sock`.
   - **remote** — the context's configured server. A remote context with no
     server is an error.
   - **embedded** — an error: *"auth: embedded context cannot dial quicbaas
     (set PLATFORMCTL_QUICBAAS_ADDR)"*

The transport follows from the address, not from `--transport`: an address that
ends in `.sock` uses the Unix socket, one that starts with `http://` or
`https://` uses REST, and any other uses gRPC.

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
| `--client-cert` | string | `""` (env `PLATFORMCTL_CLIENT_CERT`) | Client certificate PEM path (`--method mtls`); see the search order below |
| `--device` | string | `""` | Path of the local FIDO2 authenticator (`--method fido2`); required when more than one is connected |
| `--rp-id` | string | `""` | Accepted and not used: the server's login options name the relying party |
| `--reader` | string | `""` (`software`) | Name of the PIV **backend** on the server (`--method piv`), not a PC/SC reader |
| `--slot` | string | `9a` | PIV slot id (`--method piv`) |
| `--pin` | string | `""` (env `PLATFORMCTL_USER_PIN`) | PIV User PIN (`--method piv`) |
| `--save-token` | bool | `false` | Persist the issued token to `--token-path` |
| `--token-path` | string | `""` (env `PLATFORMCTL_TOKEN_PATH`) | Where to write the token; defaults to `~/.platformctl/session.token` |

When `--method` is omitted the CLI looks for a method:

1. a client certificate — `--client-cert`, else `PLATFORMCTL_CLIENT_CERT`,
   `XKMSCTL_CLIENT_CERT`, `QUICBAAS_CLIENT_CERT`, `QRDB_CLIENT_CERT`, else
   `~/.platformctl/admin.pem`, else `~/.config/platformctl/admin.pem`. The first
   file that exists selects `mtls`;
2. otherwise an attached FIDO2 authenticator, and a certificate in the PIV slot.
   One of the two is selected. When both are present the login fails and asks
   for `--method`; when neither is, it fails with *"no auth method available"*.

`--method mtls` searches for its certificate in the same order.

```bash
# mTLS with an explicit certificate
platformctl auth login --method mtls --client-cert ./client.pem --save-token

# FIDO2, naming one of several connected authenticators
platformctl auth login --method fido2 --device /dev/hidraw3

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
| `--user` | string | `""` | Filter by user/subject (admin) |

```bash
platformctl auth factor list
platformctl auth factor list --user alice
```

Output is tab-separated with a header row:
`ID  TYPE  USER  TENANT  ENROLLED  REVOKED`. Timestamps are RFC 3339; an
un-revoked factor shows `-`. With no enrolments it prints
`(no enrolled factors)`.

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
Neither verb needs a session — that is the point of the ceremony.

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
resolves to the loopback default.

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
| `admin.crt` / `admin.key` missing | `admin: cannot read "<path>": <cause>` |
| `admin.crt` / `admin.key` not usable | `admin: "<path>" is not usable credential material` |
| Platform API unreachable | `admin: cannot reach the platform API at <endpoint>: <cause>` |
| Proof rejected, or ceremony already closed | `admin: the platform refused the claim (HTTP 403): <reason>` |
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
| Any error | Non-zero exit; `Error: <message>` on stderr, with no usage text |
| Missing positional factor id | `ErrMissingFactorID`, before anything is dialled |
| Unimplemented `credential` verb | `PendingCredentialBackendError` |

Scripts must parse the text, or use the [SDK](engineering.md).

---

## 6. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/daemon/cli.md`](../daemon/cli.md) §2 — the persistent flag set
- [`docs/iam/cli.md`](../iam/cli.md) — user, group, role and policy verbs
