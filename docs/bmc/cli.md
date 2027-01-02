# BMC — CLI

> **Status: NORMATIVE** · Scope: `platformctl bmc` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> The verbs and flags are defined in `pkg/cli/commands/bmc/`. All hosts in
> examples are placeholders.

---

## 1. Command group

```
platformctl bmc          Baseboard Management Controller operations
platformctl bmc cert     Manage BMC web server certificates
platformctl bmc user     Manage BMC user accounts
```

Nineteen entries registered in `NewCommand` (`bmc.go`): seventeen leaf verbs plus
the `cert` and `user` groups.

| Verb | Group | Reaches the BMC via |
|---|---|---|
| `power-on`, `power-off`, `power-reset`, `power-cycle`, `power-status` | — | daemon REST **or** standalone |
| `set-boot-device`, `get-boot-device` | — | daemon REST **or** standalone |
| `mount-iso`, `unmount-iso`, `media-status` | — | daemon REST **or** standalone |
| `sensors`, `system-info`, `mac` | — | daemon REST **or** standalone |
| `provision`, `provision-status` | — | daemon REST only |
| `console` | — | daemon gRPC SDK (`unix`, `grpc` or `embedded`) or standalone |
| `cert get`, `cert status`, `cert replace` | `cert` | daemon **gRPC SDK** or standalone |
| `cert restore` | `cert` | daemon gRPC SDK only |
| `enroll` | — | daemon gRPC SDK only |
| `user list`, `user create`, `user delete`, `user update-password`, `user update-access` | `user` | daemon gRPC SDK or standalone |

## 2. Three client paths, not one

This group does **not** use a single transport, and knowing which path a verb
takes is what makes its flags make sense.

| Path | Verbs | Flags it needs |
|---|---|---|
| **Raw HTTP to platformd** — builds its own `*http.Client` and calls `/api/v1/bmc/...` | power, boot device, virtual media, sensors, system-info, mac, provision, provision-status | `--server-url`, `--profile-id`, `--ca-cert`, `--client-cert`, `--client-key` |
| **gRPC SDK to platformd** — `cli.NewBaseCommand` → `base.Client().BMC()` → `sdk/go/services/bmc` | `cert get`/`status`/`replace`/`restore`, `enroll`, `user *`, `console` | `--profile-id` plus the `platformctl` persistent transport flags |
| **Standalone** — direct IPMI/Redfish, no daemon | everything except `provision`, `provision-status`, `enroll`, `cert restore` | `--bmc-host` and the `--bmc-*` set |

`--server-url` is **not** a `platformctl` persistent flag; it is registered
per-verb only on the raw-HTTP path. The SDK-path verbs use the persistent
`--server` / `--transport` / `--context` flags instead. Passing `--server-url`
to `bmc enroll` does nothing.

### Global (`platformctl` persistent) flags

`pkg/cli/commands/root.go`. Precedence is **flag > environment > config file >
built-in default**.

| Flag | Short | Default | Environment | Meaning |
|---|---|---|---|---|
| `--config` | `-c` | platform default | `PLATFORMCTL_CONFIG` | Config file |
| `--context` | | current-context | `PLATFORMCTL_CONTEXT` | Named context |
| `--transport` | | from context | `PLATFORMCTL_TRANSPORT` | `unix`, `grpc`, `rest`, `quic`, `mcp`, `embedded` |
| `--server` | | from context | `PLATFORMCTL_SERVER` | Server address |
| `--server-name` | | | `PLATFORMCTL_SERVER_NAME` | TLS SNI / verification hostname |
| `--output` | `-o` | `table` | `PLATFORMCTL_OUTPUT` | `table`, `json`, `yaml` |
| `--verbose` | `-v` | `false` | | Verbose output |
| `--no-color` | | `false` | `NO_COLOR` | Disable colour |

**`--transport embedded` reaches the SDK-path verbs only** (`cert`, `enroll`,
`user`, `console`): they call the `platformd` that `platformctl` hosts in-process, whose
`ServiceRegistry.BMC` carries every `BMCService` RPC ([api.md](api.md) §2). The
raw-HTTP verbs do not use `--transport`. Use `--bmc-host` standalone mode when
there is no daemon to host.

### Daemon-mode flags (raw-HTTP path)

Registered individually on power, boot, media, sensor, system-info, mac,
provision and provision-status verbs.

| Flag | Type | Default | Environment | Meaning |
|---|---|---|---|---|
| `--server-url` | string | `""` | | platformd URL (**required** in daemon mode) |
| `--profile-id` | string | `""` | | Device profile ID (**required** in daemon mode) |
| `--ca-cert` | string | `""` | `PLATFORM_CA_CERT` | CA bundle verifying the platformd certificate |
| `--client-cert` | string | `""` | `PLATFORM_CLIENT_CERT` | Client certificate for mutual TLS |
| `--client-key` | string | `""` | `PLATFORM_CLIENT_KEY` | Client key |

`InsecureSkipVerify` is never set on this client. With no CA bundle the system
trust store is used.

### Standalone flags

Registered by `addStandaloneFlags` on every verb that supports the direct path.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--bmc-host` | string | `""` | BMC IP or hostname. **Setting it selects standalone mode** |
| `--bmc-port` | int | `0` | `0` → 443 for Redfish, 623 for IPMI |
| `--bmc-user` | string | `""` | BMC username (**required** in standalone mode) |
| `--bmc-pass` | string | `""` | BMC password. Prefer `--bmc-pass-file` |
| `--bmc-pass-file` | string | `""` | Path to a password file; mode must be `0600` or stricter |
| `--bmc-protocol` | string | `auto` | `redfish`, `ipmi`, or `auto` (probe) |
| `--bmc-pin` | string | `""` | Hex SHA-256 SPKI fingerprint of the BMC TLS leaf |
| `--bmc-ca-file` | string | `""` | PEM CA bundle for the BMC. Mutually exclusive with `--bmc-pin` |

**The raw-HTTP verbs enforce the mode.** `checkModeConflict` rejects both flag
sets together (`ErrBMCFlagConflict`) and rejects neither (`ErrBMCNoMode`). The
`cert` and `user` verbs do not make this check: they run standalone when
`--bmc-host` is set and use the daemon otherwise.

`--bmc-protocol auto` probes the BMC for up to 5 seconds; a BMC that does not
answer is `ErrBMCStandaloneNotReachable`. A missing user name or password is
`ErrBMCMissingCredential`.

`--bmc-pin` and `--bmc-ca-file` take effect when the client is Redfish, and on
the standalone `cert` verbs. With `--bmc-protocol ipmi` they are ignored, also by
the media verbs, whose HTTPS connection then trusts only the system roots. Use
`--bmc-protocol redfish` for media on a BMC with a self-signed certificate.

Every HTTPS connection to a BMC is TLS 1.3 only. A BMC that offers only older
versions fails with `ErrTLS13Required`; no flag lowers the minimum.

**`--bmc-pass` and `--bmc-pass-file` are mutually exclusive.** A password file
whose permission bits allow group or other access is refused outright with
`ErrBMCInsecurePasswordFile` — it is not read and then warned about.

**Standalone Redfish with neither `--bmc-pin` nor `--bmc-ca-file`:**

- On an interactive terminal, `platformctl` dials once with verification off to
  capture the peer certificate — exchanging no application data — prints the
  subject, issuer, expiry and SPKI pin to stderr, and requires you to type
  `yes` or `y`. It then reconnects *pinned*, and tells you the `--bmc-pin` value to
  use next time.
- Non-interactively it fails with `ErrBMCNoPinOrCAFile`. Scripts must pin.

---

## 3. Power

| Verb | Purpose |
|---|---|
| `power-on` | Power on |
| `power-off` | Power off (hard) |
| `power-reset` | Hard reset |
| `power-cycle` | Off then on |
| `power-status` | Query state |

Flags: the daemon-mode set and the standalone set (§2). No verb-specific flags.

```bash
platformctl bmc power-on \
    --server-url https://platform.example.com:8443 \
    --profile-id 42

platformctl bmc power-status \
    --bmc-host bmc.example.com \
    --bmc-user admin \
    --bmc-pass-file "$XDG_CONFIG_HOME/platform/bmc.pass" \
    --bmc-protocol redfish \
    --bmc-pin <spki-sha256-hex>
```

Daemon mode POSTs `{"action":"on"|"off"|"reset"|"cycle"}` to
`/api/v1/bmc/{profileID}/power`. `power-status` GETs the same path.

---

## 4. Boot device

**`set-boot-device`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--device` | string | `""` | **Required.** `pxe`, `disk`, `cdrom`; standalone mode also `virtual_media`, `none` |
| `--persistent` | bool | `false` | Survive reboots |

**`get-boot-device`** takes no verb-specific flags.

```bash
platformctl bmc set-boot-device \
    --server-url https://platform.example.com:8443 \
    --profile-id 42 --device pxe --persistent
```

**The CLI's accepted device set is not the API's.** `validBootDevices` in
`pkg/cli/commands/bmc/helpers.go` accepts `pxe`, `disk`, `cdrom`, `bios`, while
`bmc.BootDevice` defines `pxe`, `disk`, `cdrom`, `virtual_media`, `none`.
In daemon mode the CLI therefore rejects `virtual_media` and `none`, which the
API accepts, and passes on `bios`, which the daemon refuses with `400`.
Standalone mode checks against `bmc.BootDevice`: it accepts `virtual_media` and
`none` and rejects `bios`. To select `virtual_media` or to clear an override
with `none`, use standalone mode, REST, gRPC or MCP.

**`--persistent` does not always mean what it says.** On boards whose quirk sets
`BootOverrideContinuous` (all Supermicro entries, and the VeloCloud EDGE840),
the Redfish path always requests `Continuous` regardless of this flag, because
X10 ATEN firmware erases a `Once` override before BIOS POST reads it. Clear it
afterwards with a `none` override, in standalone mode or through the API.

---

## 5. Virtual media

**`mount-iso`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--iso-url` | string | `""` | **Required.** URL of the ISO |

**`unmount-iso`**, **`media-status`**: no verb-specific flags.

```bash
platformctl bmc mount-iso \
    --server-url https://platform.example.com:8443 \
    --profile-id 42 \
    --iso-url https://images.example.com/installer.iso

platformctl bmc media-status --server-url https://platform.example.com:8443 --profile-id 42
platformctl bmc unmount-iso  --server-url https://platform.example.com:8443 --profile-id 42
```

Virtual media is a Redfish operation. On a `protocol: ipmi` profile the IPMI
client opens an embedded Redfish connection on port 443 with the same
credentials — so the BMC's HTTPS port must be reachable even when the profile
says IPMI. It does so only when the profile's port is the standard one (623 or
443, or none): on any other port the controller behind 443 can be a different
one, so the operation is refused and the password is not sent. Use a
`protocol: redfish` profile with the controller's HTTPS port instead.

`mount-iso` only takes a URL. The richer `bmc.MediaSpec` form — explicit
`Protocol` (`http`, `https`, `cifs`, `nfs`), share `Username`/`Password`,
`WriteProtected` — has no CLI surface; reach it in-process through `pkg/bmc`.

---

## 6. Sensors and system info

`sensors` and `system-info` take no verb-specific flags.

```bash
platformctl bmc sensors     --server-url https://platform.example.com:8443 --profile-id 42
platformctl bmc system-info --bmc-host bmc.example.com --bmc-user admin \
    --bmc-pass-file /etc/platform/bmc.pass --bmc-protocol ipmi
```

On IPMI, sensors come from SDR repository parsing and system info from FRU
data; on Redfish, from the Thermal/Power and System resources.

The `Health` line of `system-info`, and `health` in its JSON output, is the
health of the machine:

| Value | Meaning |
|---|---|
| `ok` | The controller reports no problem |
| `warning` | A part needs attention |
| `critical` | A part has failed or is outside its critical limits |
| `unknown` | The controller reports no health, or the sensors could not be read |

On Redfish it is `Status.Health` of the System resource. On IPMI it is the
worst status among the sensors, so the verb reads every sensor and takes longer
on a slow controller. A sensor that returns no valid reading, such as that of an
empty slot, does not count. A failed sensor read does not fail the verb.

---

## 7. `platformctl bmc provision`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--iso-url` | string | `""` | ISO for provisioning (optional) |

Daemon-only. `POST /api/v1/bmc/{profileID}/provision`. The standalone flags are
registered on the command but passing `--bmc-host` returns
`ErrBMCRequiresDaemon{Subcommand: "provision"}` — BMC profile persistence
requires `platformd`.

```bash
platformctl bmc provision \
    --server-url https://platform.example.com:8443 \
    --profile-id 42 --iso-url https://images.example.com/installer.iso
```

**This returns an error on a stock daemon.** `pkg/api/daemon/daemon.go`
constructs the BMC gRPC service with a nil baremetal orchestrator, so
`Provision` and `ProvisionStatus` answer `Unavailable` (service not configured)
until one is wired via `SetBaremetalService`. The REST route of both verbs
answers 503 on such a daemon.

### `platformctl bmc provision-status`

Prints the state of a profile's provisioning run, as `power-status` and
`media-status` print theirs. No verb-specific flags.
`GET /api/v1/bmc/{profileID}/provision`.

```bash
platformctl bmc provision-status \
    --server-url https://platform.example.com:8443 --profile-id 42
```

| Field (`--output json`, `yaml`) | Meaning |
|---|---|
| `profile_id` | Device profile ID |
| `provision_id` | ID of the provisioning run |
| `status` | `pending`, `connecting`, `setting_boot`, `mounting_iso`, `powering_on`, `installing`, `finalizing`, `complete` or `failed` |
| `message` | Text the run reports; absent when there is none |
| `started_at`, `updated_at` | Start of the run and its last change (RFC 3339) |

Daemon-only: `platformd` holds the state, so `--bmc-host` returns
`ErrBMCRequiresDaemon{Subcommand: "provision-status"}` before any connection to
the BMC. A profile with no run gives `ErrUnexpectedStatus` with status 404.

---

## 8. `platformctl bmc mac`

Daemon or standalone. With `--server-url` and `--profile-id` it reads
`GET /api/v1/bmc/{profileID}/macs` from `platformd`; with `--bmc-host` it
connects to the BMC itself. Both flag sets together, or neither, is an error.

```bash
platformctl bmc mac \
    --server-url https://platform.example.com:8443 \
    --profile-id 42

platformctl bmc mac \
    --bmc-host bmc.example.com \
    --bmc-user ADMIN \
    --bmc-pass-file "$XDG_CONFIG_HOME/platform/bmc.pass" \
    --bmc-protocol ipmi
```

`--output json` prints `{"profile_id": "42", "macs": ["..."]}` through the
daemon and `{"host": "...", "macs": ["..."]}` standalone, primary MAC first.
Through the daemon, a controller whose addresses cannot be read out of band
gives status 501, and one that reports no address gives 404.

Two discovery paths, chosen automatically:

- **Redfish** walks the system's `EthernetInterfaces` collection and returns
  every valid unicast MAC.
- **IPMI (Supermicro OEM)** issues NetFn `0x30` / Cmd `0x21` over the RMCP+
  session. This is the only out-of-band path on X10 ATEN firmware, whose
  Redfish `EthernetInterfaces` collection is empty. The OEM command is gated on
  the IANA enterprise number from Get Device ID — a model-independent check, so
  rebadged Supermicro boards with an empty SMBIOS model string still take it.
  Other vendors fall through to a Redfish probe.

The same dispatch backs `platformctl bootstrap discover`, so IPMI-only fleets
need no operator-supplied MAC list.

---

## 9. `platformctl bmc console`

With `--profile-id` the session goes through `platformd` (`AttachConsole`,
[api.md](api.md) §2.1): the daemon holds the BMC credential, the caller needs
the `bmc:console` scope, and the audit trail records who opened the console and
when it ended. With `--bmc-host` the command connects to the BMC itself. Both
together are `ErrBMCFlagConflict`; neither is `ErrProfileIDRequired`.

The console is a bidirectional stream, so the daemon path needs the `unix`,
`grpc` or `embedded` transport. On `rest`, `quic` or `mcp` the command fails
with `ErrBMCConsoleTransport` before it connects; choose another one with
`--transport`.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--profile-id` | string | `""` | Device profile ID (**required** in daemon mode) |
| `--log-file` | string | `""` | Capture output to a file instead of an interactive terminal |
| `--send-break` | bool | `false` | Send one serial break and exit |
| `--send` | string array | `nil` | Send a literal string, then continue. Repeatable |
| `--send-delay` | duration | `500ms` | Delay between consecutive `--send` strings |
| `--sol-instance` | uint8 | `0` | IPMI 2.0 SOL payload instance (Table 24-2). `0` consults the quirk registry, falling back to `0x01`. Standalone mode only: with `--profile-id` it is `ErrBMCFlagConflict` |

Plus the standalone flag set. The console always runs over IPMI: `auto` means
`ipmi` here, and `--bmc-protocol redfish` is refused
(`ErrBMCConsoleNotSupported`), because Redfish exposes no SOL transport. The
log file is replaced on every run and has mode `0600`. When stdin is not a
terminal and no `--log-file` is given, the output goes to stdout.

`Ctrl+]`, SIGINT, SIGTERM, SIGHUP, the end of the stream and an error all
restore the terminal and close the session. On the daemon path the command waits
for `platformd` to release the console, and fails when `platformd` reports that
the session did not close cleanly.

```bash
# Interactive, through platformd
platformctl bmc console --profile-id 42

# Capture through platformd without a TTY
platformctl bmc console --profile-id 42 --log-file /var/log/sol-node-01.log

# Interactive; Ctrl+] disconnects, stdin is in raw mode for the session
platformctl bmc console \
    --bmc-host bmc.example.com --bmc-user admin \
    --bmc-pass-file /etc/platform/bmc.pass --bmc-protocol ipmi

# Capture without a TTY
platformctl bmc console \
    --bmc-host bmc.example.com --bmc-user admin \
    --bmc-pass-file /etc/platform/bmc.pass --bmc-protocol ipmi \
    --log-file /var/log/sol-node-01.log

# Drive a recovery non-interactively
platformctl bmc console \
    --bmc-host bmc.example.com --bmc-user admin \
    --bmc-pass-file /etc/platform/bmc.pass --bmc-protocol ipmi \
    --log-file recovery.log --send 'reset\r' --send 'boot\r'

# Kick a stuck firmware menu
platformctl bmc console --bmc-host bmc.example.com --bmc-user admin \
    --bmc-pass-file /etc/platform/bmc.pass --bmc-protocol ipmi --send-break
```

Recognized escapes in `--send`: `\r`, `\n`, `\t`, `\\`, `\e` (ESC, `0x1b`),
`\xNN`. **Unknown escapes are rejected**, so a typo cannot silently become a
literal backslash sequence on the console.

**A zero-byte SOL log is almost always the wrong payload instance.** Activating
instance `0x01` against a board wired to `0x02` succeeds at the protocol level
and streams nothing. `--sol-instance 2` in standalone mode is the diagnostic; a
quirk entry is the fix.

---

## 10. `platformctl bmc cert`

Four verbs: `get`, `status`, `replace`, `restore`.

| Flag | Type | Default | Verbs | Meaning |
|---|---|---|---|---|
| `--profile-id` | string | `""` | all four | Device profile ID (**required** in daemon mode and on `restore`) |
| `--cert` | string | `""` | `replace` | **Required.** Path to the PEM certificate |
| `--key` | string | `""` | `replace` | **Required.** Path to the PEM private key |
| `--factory` | bool | `false` | `restore` | **Required.** Confirms the restore |

`get`, `status` and `replace` also take the standalone flag set. In standalone
mode they always talk to the BMC's HTTPS server, whatever `--bmc-protocol`
says: `--bmc-port` `0` means 443, and the pin or CA bundle verifies the server.

`get` and `status` run the **same code path** and print the same fields:
subject, issuer, serial, not-before, not-after, days remaining, SANs,
fingerprint. `status` exists as a name for renewal monitoring.

```bash
platformctl bmc cert get --profile-id 42
platformctl bmc cert get --profile-id 42 --output json

# Capture a pin for later scripted use — this is how you obtain --bmc-pin
platformctl bmc cert get --bmc-host bmc.example.com --bmc-user admin \
    --bmc-pass-file /etc/platform/bmc.pass

platformctl bmc cert replace --profile-id 42 \
    --cert <install-dir>/certs/bmc.pem --key <install-dir>/certs/bmc-key.pem

platformctl bmc cert restore --profile-id 42 --factory
```

**`cert get` works against any BMC**, including one whose firmware supports no
certificate management: it reads the live TLS handshake peer certificate rather
than asking a backend.

**`--factory` on `restore` must be given.** It exists only to make accidental
invocation impossible. Restore removes the platform-issued certificate and cannot be undone without re-enrolling. It also does **not**
re-upload your backup — the platform never held that key; the BMC regenerates
its own self-signed certificate.

`cert restore` has **no standalone mode**: the ceremony deletes the platform's
SPKI pin, removes DANE TLSA records and clears `Device.BMCEnrollment`, none of
which exist without a daemon. For a controller on another port than 443 that an
older release enrolled, the step `dane-unpublish-legacy` reports the records
under port 443; see [user.md](user.md#one-address-several-controllers).

---

## 11. `platformctl bmc user`

Five verbs. All accept `--profile-id` (daemon) or the standalone flag set.

| Flag | Type | Default | Verbs | Meaning |
|---|---|---|---|---|
| `--username` | string | `""` | `create`, `delete`, `update-password`, `update-access` | **Required.** Account name |
| `--role` | string | `""` | `create`, `update-access` | **Required.** Privilege |
| `--slot` | uint32 | `0` | `create` | User slot; `0` assigns one |
| `--channel` | uint32 | `1` | `create`, `update-access` | IPMI channel |

`list` takes no verb-specific flag. No verb enables or disables an account;
the API does ([api.md](api.md) §6).

Valid `--role` values: `administrator`, `operator`, `user`, `callback`,
`no-access`.

```bash
platformctl bmc user list --profile-id 42
platformctl bmc user list --profile-id 42 --output json

platformctl bmc user create --profile-id 42 --username operator1 --role operator
platformctl bmc user update-password --profile-id 42 --username operator1
platformctl bmc user update-access  --profile-id 42 --username operator1 --role administrator
platformctl bmc user delete --profile-id 42 --username operator1
```

**Passwords are never flags.** `create` and `update-password` prompt on stderr;
there is no `--password`. That is deliberate — a password in `argv` is visible
in `ps` and in shell history.

`delete`, `update-password` and `update-access` take a `--username` and resolve
the slot by listing accounts first. `--slot` on `create` exists for hardware
that requires an explicit slot; `0` auto-assigns.

---

## 12. `platformctl bmc enroll`

| Flag | Type | Default | Environment | Meaning |
|---|---|---|---|---|
| `--profile-id` | string | `""` | | **Required** |
| `--device-id` | string | `""` | | Device ID to stamp the enrollment on. Default: the device already enrolled at the profile's BMC host and port |
| `--backups-dir` | string | `""` | `PLATFORMCTL_BACKUPS_DIR` | Persist the factory certificate and full result client-side |
| `--replace-certificate` | bool | tri-state | | Override the profile's `replace-certificate` |
| `--rotate-password` | bool | tri-state | | Override `rotate-password` |
| `--dns-register` | bool | tri-state | | Override `dns-register` |
| `--dane-publish` | bool | tri-state | | Override `dane-publish` |

**The four override flags are tri-state, not booleans with a `false` default.**
The command inspects `cmd.Flags().Changed(name)`: a flag you did not pass sends
a nil pointer and the profile's stored value is used unchanged. Passing
`--rotate-password=false` is therefore meaningfully different from omitting it.
The cobra default of `false` shown above is the *variable's* zero value, not the
effective behavior.

```bash
# Use the profile's stored enrollment policy
platformctl bmc enroll --profile-id 7

# Override individual steps for this invocation only
platformctl bmc enroll --profile-id 7 \
    --replace-certificate --rotate-password --dns-register --dane-publish

# Keep the factory-certificate evidence
platformctl bmc enroll --profile-id 7 --backups-dir <install-dir>/backups
```

With `--backups-dir` (or `PLATFORMCTL_BACKUPS_DIR`) set and a factory
certificate returned, three files are written under `<dir>/<hostname>/bmc/`,
directory mode `0700`, files `0600`:

| File | Contents |
|---|---|
| `factory-cert.pem` | PEM factory TLS certificate |
| `factory-cert.json` | Subject, issuer, serial, validity, SPKI SHA-256, DER SHA-256, capture time |
| `enrollment.json` | The full enrollment result, all steps |

With neither set, a notice goes to stderr and no backup is written. The backup
is **identity evidence only** — the platform never holds the factory key and can
never re-deploy it.

The result lists every ceremony step — `trust`, `factory-cert`, `credentials`,
`replace-certificate`, `dns-register`, `dane-publish`, `device-stamp` — with an
outcome each, including skipped ones and why. When the call itself fails, only
the error is printed.

---

## 13. Exit codes and output

`0` on success, non-zero on failure. `--output json` and `--output yaml` are
the parseable forms, with the same field names; the `table` renderer is for
humans and its columns are not a stable interface.
Interactive prompts (password entry, SPKI confirmation) go to **stderr**, so
`--output json` piped to a parser stays clean.

The daemon REST path unwraps the platform envelope
(`{"code","success","error","payload"}`) transparently; a non-empty
`error` string becomes `ErrUnexpectedStatus`.
