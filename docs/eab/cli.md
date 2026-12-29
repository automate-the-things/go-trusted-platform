# ACME External Account Binding — CLI

> **Status: NORMATIVE** · Scope: `pkg/eab/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. There is no `platformctl eab` command group

No command in `pkg/cli/commands/root.go` is named `eab`. **EAB credentials
cannot be created, listed, revoked, validated or cleaned up from the CLI.**
Use the API, which carries all eleven operations on every transport
([api.md](api.md)), or the desktop GUI. §6 records the gap.

What the CLI has is the **consuming** side: three verbs take an already-issued
credential as flags.

---

## 2. `platformctl provision fetch-config`

Fetch this device's platform configuration from a provisioning server. Used
by hand or by an unattended script. `autoinstall.sh` does not call it. The
`--ek-cert` flag, which a server with its default settings requires, is in
[the provisioning CLI](../provisioning/cli.md).

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--server-url` | string | `""` | yes | Provisioning server URL |
| `--ek-serial` | string | `""` | yes | Device EK serial number |
| `--mac` | string | `""` | yes | Device MAC address |
| `--eab-kid` | string | `""` | **yes** | EAB key ID |
| `--eab-hmac` | string | `""` | **yes** | EAB HMAC key, `base64url` without padding |
| `--output` | string | `""` | yes | Path to write the config YAML |

```bash
platformctl provision fetch-config \
    --server-url https://platform.example.com:8443 \
    --ek-serial ABC123 \
    --mac 00:11:22:33:44:55 \
    --eab-kid REPLACE_WITH_KEY_ID \
    --eab-hmac REPLACE_WITH_BASE64URL_HMAC \
    --output /tmp/platform-config.yaml
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Config fetched and written to `--output` |
| `1` | Error — including a refused EAB credential |
| `2` | Server returned `pending`: the device waits for approval, run `provision interactive` |

Exit code `2` is not a failure: the server has the request and waits for approval.

**`--eab-hmac` is a secret on the command line.** It appears in the process
table and, on an interactive shell, in history. It is acceptable inside a
non-interactive script; it is not acceptable typed by hand on a
shared machine.

---

## 3. `platformctl provision interactive`

Browser-approved provisioning for a device the server has not yet approved. Run
after `fetch-config` exits `2`.

Same flags as `fetch-config`, with the same defaults and all required, plus:

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--timeout` | int | `600` | no | Seconds to poll before giving up |

```bash
platformctl provision interactive \
    --server-url https://platform.example.com:8443 \
    --ek-serial ABC123 \
    --mac 00:11:22:33:44:55 \
    --eab-kid REPLACE_WITH_KEY_ID \
    --eab-hmac REPLACE_WITH_BASE64URL_HMAC \
    --output /tmp/platform-config.yaml \
    --timeout 300
```

Prints the session's address as a QR code, with the address as text below it.
Then polls every 5 seconds (`pollIntervalSeconds`) until the operator approves the
device or the timeout expires (`ErrPollTimeout`). `--timeout 0` or negative is
rejected with `ErrInvalidTimeout`.

---

## 4. `platformctl install system`

Installs the platform onto local disk. The EAB pair is used only when the control
plane signs a Secure Boot DB digest for the installer. That needs all three of:
Secure Boot enabled, `resign-mode: remote` under `secure-boot` in the
configuration file, and `--provision-server-url`.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--provision-server-url` | string | `""` | for remote signing | Provisioning server URL |
| `--eab-kid` | string | `""` | for remote signing | EAB key ID |
| `--eab-hmac` | string | `""` | for remote signing | EAB HMAC key, `base64url` without padding |

Remote signing also needs `--ek-serial` or `--mac`, to name the device. The
other flags of this verb are in [`docs/installer/cli.md`](../installer/cli.md).

```bash
platformctl install system \
    --config /etc/platformd/install.yaml \
    --provision-server-url https://platform.example.com:8443 \
    --ek-serial ABC123 \
    --mac 00:11:22:33:44:55 \
    --eab-kid REPLACE_WITH_KEY_ID \
    --eab-hmac REPLACE_WITH_BASE64URL_HMAC
```

The remote-signing path posts to `/api/v1/provisioning/sign` after fetching a
nonce from `/api/v1/provisioning/config/nonce`, authenticating with the EAB pair
plus the device's EK identity. See [`docs/provisioning/`](../provisioning/).

---

## 5. Errors

| Error | Message | Cause |
|---|---|---|
| `ErrEABKIDRequired` | `provision: --eab-kid is required` | `--eab-kid` empty |
| `ErrEABHMACRequired` | `provision: --eab-hmac is required` | `--eab-hmac` empty |
| `ErrInvalidTimeout` | `provision: invalid timeout value: <n> (must be > 0)` | `--timeout <= 0` on `provision interactive` |
| `ErrUnexpectedStatus` | `provision: unexpected HTTP status <code>: <body>` | The server refused the request: 401 for an EAB pair that does not validate, 403 for a credential issued for another profile |

---

## 6. Recorded gaps

**No `platformctl eab` group.** An operator issues a credential with the REST
API, the Go SDK (`sdk/go/services/eab`), the JavaScript SDK
(`sdk/javascript/src/services/eab-service.ts`), an MCP client or the desktop GUI
(`cmd/platformctl/bindings_eab.go`).

The three verbs above belong to [`docs/provisioning/`](../provisioning/) and
[`docs/installer/`](../installer/). They are documented here because their EAB
flags are this feature's only presence in the CLI.

---

## 7. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/daemon/cli.md`](../daemon/cli.md) §2 — persistent `platformctl` flags
