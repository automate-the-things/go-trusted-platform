# Zero-Touch Provisioning — CLI

> **Status: NORMATIVE** · Scope: `platformctl provision`, `install`, `iso`, `pxe` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

---

## 1. Four command groups

```
platformctl provision    Device provisioning operations
platformctl install      System installation operations
platformctl iso          ISO build and test operations
platformctl pxe          PXE provisioning workflow
```

`platformctl bmc` is documented in [`docs/bmc/cli.md`](../bmc/cli.md) and
`platformctl bootstrap` in [`docs/bootstrap/cli.md`](../bootstrap/cli.md).

### Global flags

`platformctl` persistent flags (`init`, `pkg/cli/commands/root.go`), precedence
**flag > environment > config file > default**:

| Flag | Short | Type | Default | Environment |
|---|---|---|---|---|
| `--config` | `-c` | string | platform default | `PLATFORMCTL_CONFIG` |
| `--context` | | string | current-context | `PLATFORMCTL_CONTEXT` |
| `--transport` | | string | from context | `PLATFORMCTL_TRANSPORT` |
| `--server` | | string | from context | `PLATFORMCTL_SERVER` |
| `--server-name` | | string | | `PLATFORMCTL_SERVER_NAME` |
| `--output` | `-o` | string | `table` | `PLATFORMCTL_OUTPUT` |
| `--verbose` | `-v` | bool | `false` | |
| `--no-color` | | bool | `false` | `NO_COLOR` |

`--transport` takes `unix`, `grpc`, `rest`, `quic`, `mcp` or `embedded`;
`--output` takes `table`, `json` or `yaml`.

**`provision fetch-config` and `provision interactive` use `--server-url`, not
`--server`.** They run on the machine being provisioned, which has no platform
context yet. Their `--output` is a file path and replaces the global one. The
`provision session` and `pxe` verbs run on an operator's machine and use the
current context.

---

## 2. `platformctl provision`

| Path | Purpose |
|---|---|
| `fetch-config` | Fetch the provisioning config from the server |
| `interactive` | Fetch it, and wait for an operator when the server opens a session |
| `session list` | List provisioning sessions |
| `session get <session-id>` | Show a session |
| `session fulfill <session-id>` | Link a device profile to a pending session |
| `session poll <session-id>` | Poll a session once |

### `provision fetch-config` and `provision interactive`

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--server-url` | string | `""` | **yes** | Provisioning server URL |
| `--ek-serial` | string | `""` | **yes** | Device EK serial number |
| `--mac` | string | `""` | **yes** | Device MAC address |
| `--ek-cert` | string | `""` | | File with the device's TPM EK certificate, PEM or DER |
| `--eab-kid` | string | `""` | **yes** | EAB key ID |
| `--eab-hmac` | string | `""` | **yes** | EAB HMAC key, unpadded base64url |
| `--output` | string | `""` | **yes** | Path the config is written to, mode `0600` |
| `--timeout` | int | `600` | | Seconds to wait for approval, above zero (`interactive` only) |

```bash
platformctl provision fetch-config \
    --server-url https://platform.example.com:8443 \
    --ek-serial 0x1A2B3C4D --mac 00:11:22:33:44:55 \
    --eab-kid kid-0f21 --eab-hmac "$EAB_HMAC" \
    --output /run/platform/config.yaml

platformctl provision interactive \
    --server-url https://platform.example.com:8443 \
    --ek-serial 0x1A2B3C4D --mac 00:11:22:33:44:55 \
    --eab-kid kid-0f21 --eab-hmac "$EAB_HMAC" \
    --output /run/platform/config.yaml --timeout 900
```

`fetch-config` exits with:

| Code | Meaning |
|---|---|
| `0` | The config was written to `--output` |
| `1` | Error |
| `2` | The server answered `pending`: run `provision interactive` |

When the server opens a session, `interactive` prints, in this order:

1. The session's URL as a QR code of block characters. The code holds the URL
   and nothing else. It is left out on a terminal too narrow for it, about 45
   columns for a usual URL.
2. The URL as text. When the server has no public address configured, the URL
   is on the host of `--server-url`.
3. The EK serial and MAC address of the device, to compare with the session.

It then polls `/api/v1/provisioning/sessions/<session-id>/poll` every 5 seconds
until an operator fulfils the session or `--timeout` passes, and writes the
configuration to `--output`. A failed poll is printed and repeated. An answer
without a configuration is an error, and no file is written.

The URL names the session on the REST API; it is not a web page. An operator
fulfils the session with `platformctl provision session fulfill`
([below](#provision-session)).

**`--eab-hmac` is a credential on the command line.** It lands in shell history
and in the process table. Expand it from a protected file or variable.

**A default server needs `--ek-cert`.** With `provisioning.require-ek` on (the
default), a matched profile is delivered only to a device that presents its EK
certificate. With it off, a profile that holds an EK certificate still needs it
([config-delivery.md](config-delivery.md#ek-certificate-binding)). Without the
flag the server answers these with 403. A file that holds no certificate is
refused before the server is asked.

### `provision session`

| Verb | Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|---|
| `fulfill` | `--profile-id` | string | `""` | **yes** | Device profile ID, a non-zero decimal uint64 |
| `poll` | `--output` | string | `""` | | File for the delivered config JSON, mode `0600`; empty prints it |

`list` and `get` have no flags of their own.

```bash
platformctl provision session list
platformctl provision session get 3f0c5e0a-6a52-4b0e-9d5c-2f6f0a1b7c11
platformctl provision session fulfill 3f0c5e0a-6a52-4b0e-9d5c-2f6f0a1b7c11 --profile-id 42
platformctl provision session poll 3f0c5e0a-6a52-4b0e-9d5c-2f6f0a1b7c11 --output /tmp/config.json
```

A device with a valid EAB credential and a matching profile gets its config at
once and never appears here. A session is opened only when the server has no EAB
credential service or no profile service; see
[api.md](api.md#32-outcome-of-a-fetch).

---

## 3. `platformctl install`

Every flag, with type, default and meaning, is in
[`docs/installer/cli.md`](../installer/cli.md).

| Verb | Purpose | Flags |
|---|---|---|
| `system` | Install a complete operating system | [§2.1](../installer/cli.md#21-platformctl-install-system) |
| `configured-disk` | Print the target disk an installer configuration names; installs nothing | [§2.4](../installer/cli.md#24-platformctl-install-configured-disk) |
| `uki` | Build a Unified Kernel Image | [§2.2](../installer/cli.md#22-platformctl-install-uki) |
| `uki-rebuild` | Rebuild and re-sign the UKI after a kernel update | [§2.3](../installer/cli.md#23-platformctl-install-uki-rebuild) |

```bash
platformctl install system --config /etc/platformd/install.yaml
platformctl install configured-disk --config /etc/platformd/install.yaml
platformctl install uki --kernel /boot/vmlinuz-lts --initramfs /boot/initramfs-lts \
    --cmdline "root=/dev/mapper/vg0-root ro" --output /boot/efi/EFI/BOOT/BOOTX64.EFI
platformctl install uki-rebuild
```

**`uki-rebuild` changes what the machine measures at boot.** New PCR values
invalidate anything sealed to the old ones: vTPM-sealed secrets, LUKS keys bound
to PCRs, golden-PCR attestation policy. Plan the re-seal and the policy update in
the same maintenance window.

---

## 4. `platformctl iso`

Every flag is in [`docs/installer/cli.md`](../installer/cli.md); those of
`iso test pxe` are also in [`docs/ipxe/cli.md`](../ipxe/cli.md).

| Verb | Purpose | Flags |
|---|---|---|
| `create` | Build the platform ISO in one command | [§3.1](../installer/cli.md#31-platformctl-iso-create) |
| `download`, `extract`, `customize`, `build` | The same steps, one at a time | [§4](../installer/cli.md#4-step-and-profile-verbs) |
| `profile list`, `profile show <profile-name>` | The built-in installation profiles | [§4](../installer/cli.md#4-step-and-profile-verbs) |
| `profile validate <config-file>` | Check an installer configuration | [§4](../installer/cli.md#4-step-and-profile-verbs) |
| `profile generate` | Write a configuration from a profile | [§4](../installer/cli.md#4-step-and-profile-verbs) |
| `test install`, `firstboot`, `boot`, `all`, `pxe`, `client-server` | Run the ISO in QEMU | [§3.2](../installer/cli.md#32-platformctl-iso-test) |
| `module-signing-key` | Generate the kernel module signing key | [§3.3](../installer/cli.md#33-platformctl-iso-module-signing-key) |

```bash
platformctl iso profile generate --profile production --output install-config.yaml
platformctl iso profile validate install-config.yaml
platformctl iso create --platform-config platform-config.yaml
platformctl iso test all --iso trusted-platform-alpine.iso
```

---

## 5. `platformctl pxe`

The PXE device workflow, over the `PXEService` client of the current context
(`pkg/cli/commands/pxe/`). Each call has 30 seconds.

| Verb | Purpose |
|---|---|
| `list` | List devices in the provisioning workflow |
| `get <device-id>` | Show one device |
| `get-by-mac <mac>` | Show the device registered with a MAC address |
| `events <device-id>` | Show the provisioning events of a device |
| `register` | Register a device by MAC address ahead of its first PXE boot |
| `authorize <device-id>` | Move a device onto its target VLAN |
| `quarantine <device-id>` | Quarantine a device |
| `retry <device-id>` | Send a failed or quarantined device back through provisioning |
| `set-state <device-id>` | Move a device to a provisioning state, recording why |
| `set-enrolled <device-id>` | Record a device's enrolment certificate |
| `remove <device-id>` | Remove a device from the provisioning workflow |
| `status` | Show the PXE service status (running, devices, iPXE server, VLANs, start time) |
| `start`, `stop` | Start or stop the PXE service |

### Flags

A verb that is not listed has no flags of its own.

| Verb | Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|---|
| `list` | `--state` | string | `""` | | Filter by state |
| `list` | `--mac` | string | `""` | | Filter by MAC address, whole or prefix, with colons or dashes |
| `list` | `--vlan` | uint32 | `0` | | Filter by current VLAN (1-4094) |
| `list` | `--limit` | int32 | `0` | | Maximum number of devices; `0` is the server's default |
| `list` | `--offset` | int32 | `0` | | Number of devices to skip |
| `register` | `--mac` | string | `""` | **yes** | MAC address of the device |
| `register` | `--port` | string | `""` | **yes** | OVS port ID the device is attached to |
| `authorize` | `--target-vlan` | uint32 | `0` | **yes** | VLAN to move the device to (1-4094) |
| `quarantine` | `--reason` | string | `""` | **yes** | Why the device is quarantined |
| `set-state` | `--state` | string | `""` | **yes** | State to move the device to |
| `set-state` | `--reason` | string | `""` | **yes** | Why the state changes |
| `set-enrolled` | `--certificate-serial` | string | `""` | **yes** | Serial of the enrolment certificate |

States: `unknown`, `discovered`, `booting`, `installing`, `install-complete`,
`enrolling`, `enrolled`, `authorizing`, `authorized`, `failed`, `quarantined`.

A missing or malformed value is refused before any call is made. The service
enforces the state machine: a transition it does not allow fails. `set-state`
cannot move a device to `discovered`, `enrolled` or `authorized`; `retry`,
`set-enrolled` and `authorize` do.

**Authorizing is the step that lets an unknown machine onto the network.** When
the service refuses it for an `enrolled` device, `authorize` moves the device to
`authorizing` and tries once more.

```bash
platformctl pxe register --mac 02:00:00:00:00:01 --port port-1
platformctl pxe list --state discovered --limit 20
platformctl pxe get-by-mac 02:00:00:00:00:01
platformctl pxe get dev-7c21
platformctl pxe events dev-7c21 -o json
platformctl pxe set-state dev-7c21 --state booting --reason "re-image"
platformctl pxe set-enrolled dev-7c21 --certificate-serial 0a1b
platformctl pxe authorize dev-7c21 --target-vlan 101
platformctl pxe quarantine dev-7c21 --reason "EK not in allow list"
platformctl pxe retry dev-7c21
platformctl pxe remove dev-7c21
platformctl pxe status
platformctl pxe stop
platformctl pxe start
```

### What the CLI does not cover

| Capability | Reach it with |
|---|---|
| Remote Secure Boot digest signing on its own | `SignDigest` ([api.md](api.md) §3); `install system` calls it when `--provision-server-url` is set |
| The install-complete report | `WebhookComplete` ([api.md](api.md) §2) |
