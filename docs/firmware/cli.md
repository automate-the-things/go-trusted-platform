# Firmware Trust — CLI

> **Status: NORMATIVE** · Scope: `platformctl secure-boot`, `platformctl authenticode`, `platformctl install uki`, `platformctl install uki-rebuild`, `platformctl iso module-signing-key` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. The command groups

```
platformctl secure-boot            Bare-metal UEFI Secure Boot operations (efivarfs)
                                   aliases: secureboot, sb
platformctl authenticode           Authenticode signing and verification
platformctl install uki            Build a Unified Kernel Image
platformctl install uki-rebuild    Rebuild and re-sign the UKI after a kernel update
platformctl iso module-signing-key Generate the stable kernel module-signing key
```

**Every verb here runs locally.** None of them talks to a daemon on a chosen
transport, with one exception: `install uki-rebuild` opens a platform SDK client
when — and only when — `secure-boot.resign-mode` is `remote` and the DB key URI
is not a `file://` reference, in order to hash-sign the digest against the
control-plane KMS. Everything else works with no server at all, including
`secure-boot status`, `secure-boot enroll --commit` and `authenticode sign`.

### Global flags

`platformctl` persistent flags (`pkg/cli/commands/root.go`). Precedence is
**flag > environment > config file > built-in default**.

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

**`-v` collides in two places.** The root binds `-v` to `--verbose`;
`install uki` and `install uki-rebuild` each bind their own local `-v/--verbose`.
Cobra resolves the local flag first. Prefer long forms in scripts.

---

## 2. `platformctl secure-boot`

Operates on the **running firmware** through `/sys/firmware/efi/efivars`. This
is the bare-metal counterpart to OVMF NVRAM-file enrollment for virtual
machines.

Safety model, enforced identically by every verb:

- `status` is strictly read-only.
- `enroll` and `enforce` **default to dry-run**; nothing is written without
  `--commit`.
- Enrollment requires the firmware to be in Setup Mode.
- The signed UKI is Authenticode-verified against the `db` certificate **before**
  any variable is written.
- Keys are written `db` → `KEK` → `PK`, PK **last**.

### 2.1 `secure-boot status`

Report firmware Secure Boot state. Performs no writes.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--efivars` | string | `/sys/firmware/efi/efivars` | no | efivarfs directory to read; override for rehearsal against a fixture directory |

Prints `SetupMode`, `SecureBoot`, `UserMode` (each rendered `enabled`/`disabled`
in table output) and a one-line summary of each of `PK`, `KEK`, `db`, `dbx`:
certificate count, hash count, other-entry count, and the X.509 subjects. A
database that is not present prints `absent`.

```bash
platformctl secure-boot status
platformctl secure-boot status -o json
```

### 2.2 `secure-boot enroll`

Enroll the platform PK, KEK and DB certificates into the running firmware.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--efivars` | string | `/sys/firmware/efi/efivars` | no | efivarfs directory |
| `--keys-dir` | string | `/etc/trusted-platform/secure-boot` | no | Directory holding `PK.crt`, `KEK.crt`, `DB.crt` and `INSTALL-DB.crt` |
| `--pk-cert` | string | `""` | no | Explicit PK certificate path; overrides `--keys-dir` |
| `--kek-cert` | string | `""` | no | Explicit KEK certificate path; overrides `--keys-dir` |
| `--db-cert` | string | `""` | no | Explicit DB certificate path; overrides `--keys-dir` |
| `--uki` | string | `/boot/efi/EFI/BOOT/BOOTX64.EFI` | no | Path to the signed unified kernel image. The default is the x86_64 loader on every architecture; on aarch64 pass `/boot/efi/EFI/BOOT/BOOTAA64.EFI` |
| `--boot-model` | string | `""` | no | Boot model of this machine: `sd`, `diskless` or `diskless-nbd`. Unset means a machine with a disk. Any other value fails with `ErrUnknownBootModel{BootModel}` |
| `--commit` | bool | `false` | no | **Actually write the variables.** Default is dry-run |

`db` takes two certificates: `DB.crt` for images that run, and `INSTALL-DB.crt`
for the installer. A diskless machine never boots an installer, so
`--boot-model diskless` or `diskless-nbd` writes `DB.crt` alone. If a machine
with a disk has no `INSTALL-DB.crt`, the verb prints a warning and goes on; that
machine then refuses an installer signed with its own key. An `INSTALL-DB.crt`
that cannot be read or parsed is an error.

Four gates run on **both** the dry run and the commit:

1. efivarfs must be readable — else `ErrEfivarsUnavailable`.
2. The firmware must be in Setup Mode — else `ErrNotSetupMode`.
3. All three certificates must load and parse as PEM — else
   `ErrCertificateLoad{Role, Path, Cause}` or `ErrNotPEMCertificate{Path}`.
4. The signed UKI must exist (`ErrUKINotFound{Path}`), must Authenticode-verify,
   and its embedded certificate must equal the DB certificate — else
   `ErrUKIVerify`.

A dry run that passes is a commit that will work, minus the writes. On commit
the firmware state is read back and reported: `SetupMode (post)` and
`SecureBoot (post)` in the table, `post_setup_mode`, `post_secure_boot` and
`post_pk_present` in JSON and YAML.

```bash
# Rehearse: every guard runs, nothing is written
platformctl secure-boot enroll

# Commit, using the default key directory
platformctl secure-boot enroll --commit

# Commit on a diskless machine: no installer certificate
platformctl secure-boot enroll --boot-model diskless --commit

# Commit with explicit certificate paths
platformctl secure-boot enroll --commit \
    --pk-cert <install-dir>/keys/PK.crt \
    --kek-cert <install-dir>/keys/KEK.crt \
    --db-cert <install-dir>/keys/DB.crt

# Rehearse against a fixture directory instead of live firmware
platformctl secure-boot enroll --efivars ./testdata/efivars --uki ./out/BOOTX64.EFI
```

### 2.3 `secure-boot enforce`

Transition the firmware into enforced Secure Boot, but only when it is provably
safe. Same flags as `enroll` (they share `addEnrollFlags`).

Behaviour:

- If Secure Boot is already enforced (`SecureBoot` set and not Setup Mode), the
  command reports success and writes nothing (`already_enforced: true` in JSON and YAML).
- Otherwise it runs the full `enroll` pipeline.
- After a **committed** enrollment the firmware state is read back and a
  Platform Key must be present; if it is not, the command fails with
  `ErrEnforceIncomplete{Reason}`.

Enforcement becomes active on the next boot.

```bash
platformctl secure-boot enforce
platformctl secure-boot enforce --commit
```

### 2.4 What `secure-boot` does not cover

| Capability | Reach it with |
|---|---|
| Generate PK/KEK/DB | The installer (`secure-boot:` config), `platformctl iso create`, which stages the certificates and a file-backed DB key onto the ISO, or `platformctl vtpm create` for a virtual machine |
| Enroll into an OVMF `OVMF_VARS.fd` file | `platformctl vtpm create` and `platformctl iso test` do it for the virtual machine they set up; no verb enrolls into a file you name |
| Delete or roll back an enrolled PK | **Firmware setup menu only** (physical or BMC access). Deliberately not a CLI verb |
| Read or write an arbitrary EFI variable | Go API only (`pkg/uefi/firmware`) |
| Set or read `TRUSTED_PLATFORM` | Go API only |
| Sign a kernel module | Go API only (`pkg/modulesign`) |

---

## 3. `platformctl authenticode`

Sign and verify PE/COFF executables (EFI binaries, Windows executables) with
Authenticode/PKCS#7. Native Go — no `sbsign`/`sbverify` required.

### 3.1 `authenticode sign`

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--key` | string | `""` | **yes** | Path to the signing private key (PEM; PKCS#1 or PKCS#8) |
| `--cert` | string | `""` | **yes** | Path to the signing certificate (PEM) |
| `--input` | string | `""` | **yes** | Path to the input PE/COFF file |
| `--out` | string | `""` | **yes** | Path to write the signed file (named `--out` so the global `-o`/`--output` format flag stays reachable) |

The signed image is written to a temporary file beside `--out`
(`.<name>.signing-*`), chmodded `0755` and renamed into place only when signing
succeeds; on failure the temporary file is removed and an existing `--out` is
left untouched. Table output prints a success line; `-o json` / `-o yaml` print
`{input, output, success, message}`.

```bash
platformctl authenticode sign \
    --key <install-dir>/secure-boot/DB.key \
    --cert <install-dir>/secure-boot/DB.crt \
    --input ./out/BOOTX64.EFI.unsigned \
    --out ./out/BOOTX64.EFI
```

The command refuses a certificate that does not certify the key.

**This verb takes a file key.** It is the offline/development path.
`install uki-rebuild` and the installer can sign with a key that stays in the
KMS (`resign-mode: remote` with a `kms://` DB key). With a `file://` DB key they
read the key file too. See
[secure-boot.md](secure-boot.md#resign-mode).

### 3.2 `authenticode verify`

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--cert` | string | `""` | no | Certificate (PEM or DER) the file must be signed by |
| `--input` | string | `""` | **yes** | Path to the signed PE/COFF file |

```bash
platformctl authenticode verify \
    --cert <install-dir>/secure-boot/DB.crt \
    --input ./out/BOOTX64.EFI
```

Verification needs no key (`authenticode.NewVerifier`): the signature is
checked against the certificate **embedded in it**. Without `--cert` that is
all it proves — the file is intact and self-consistently signed. With `--cert`
the embedded signer must also be exactly that certificate, otherwise the
command fails naming both subjects; this is the same binding `uefi.VerifySignedUKI`
enforces for `secure-boot enroll`. No chain is built and no trust anchor is
consulted.

---

## 4. `platformctl install uki`

Build a Unified Kernel Image. The output is **unsigned**; sign it with
`platformctl authenticode sign`.

| Flag | Short | Type | Default | Required | Meaning |
|---|---|---|---|---|---|
| `--kernel` | | string | `""` | **yes** | Path to the kernel image (vmlinuz) |
| `--initramfs` | | string | `""` | **yes** | Path to the initramfs |
| `--cmdline` | | string | `""` | **yes** | Kernel command line |
| `--output` | | string | `""` | **yes** | Output path for the UKI |
| `--osrelease` | | string | `""` | no | Path to an os-release file; a read failure warns and is skipped |
| `--stub` | | string | `""` | no | Path to the EFI stub for the native builder; defaults to the host architecture's systemd stub (`linuxx64.efi.stub` on x86_64, `linuxaa64.efi.stub` on aarch64). Ignored with `--use-objcopy` |
| `--use-objcopy` | | bool | `false` | no | Use the objcopy-based builder instead of the native Go PE patcher |
| `--verbose` | `-v` | bool | `false` | no | Verbose logging |
| `--debug` | | bool | `false` | no | Debug logging (implies verbose) |

```bash
platformctl install uki \
    --kernel /boot/vmlinuz-6.6.64-0-lts \
    --initramfs /boot/initramfs-6.6.64-0-lts \
    --cmdline "root=/dev/mapper/cryptroot ro quiet" \
    --output /boot/efi/EFI/BOOT/BOOTX64.EFI

# native builder, custom stub and os-release
platformctl install uki \
    --kernel /boot/vmlinuz \
    --initramfs /boot/initramfs \
    --cmdline "root=/dev/mapper/cryptroot ro" \
    --output /boot/efi/EFI/Linux/linux.efi \
    --stub /usr/lib/systemd/boot/efi/linuxx64.efi.stub \
    --osrelease /etc/os-release

# objcopy builder (no stub: it ignores --stub)
platformctl install uki \
    --kernel /boot/vmlinuz \
    --initramfs /boot/initramfs \
    --cmdline "root=/dev/mapper/cryptroot ro" \
    --output /boot/efi/EFI/Linux/linux.efi \
    --use-objcopy
```

`install uki` declares its own `--output` (the UKI path), which shadows the
global `-o`/`--output` format flag on this command, just as its `-v` shadows
the global verbose shorthand.

The default builder patches PE headers in Go and needs no external tools. The
objcopy builder prefers `llvm-objcopy`, falls back to `objcopy`, then to
`/usr/bin/llvm-objcopy` and `/usr/bin/objcopy`, and warns at construction time
if none is found — the failure then surfaces during the build, not at flag
parsing.

**Stub selection.** The native builder picks its default stub from the host
architecture when it is constructed (`uki.StubPath(uki.HostArchitecture())`);
`SetArchitecture` records the target architecture but does not change the stub,
so a cross-architecture UKI needs an explicit `--stub`. The objcopy builder
never reads a stub: it uses the kernel as the base PE, always records
`x86_64`, and silently ignores `--stub`.

---

## 5. `platformctl install uki-rebuild`

Rebuild and re-sign the UKI on an installed, booted node. Normally invoked
automatically when a kernel package changes. An install with
`secure-boot.enabled` writes two hooks for this:

| Hook | Runs `uki-rebuild` |
|---|---|
| `/etc/kernel/install.d/90-trusted-platform-uki.install` | When `kernel-install` adds or changes a kernel |
| `/etc/apk/commit_hooks.d/90-trusted-platform-uki` | On Alpine, after an `apk` transaction, only if the newest kernel is newer than the live UKI. A failure is written to the system log and does not fail `apk` |

Without a rebuild, the node keeps booting the UKI with the old kernel, and a
node that enforces Secure Boot refuses any new UKI that is not signed.

| Flag | Short | Type | Default | Required | Meaning |
|---|---|---|---|---|---|
| `--kver` | | string | `""` | no | Kernel version to rebuild for; default is the newest under `/lib/modules` |
| `--config` | | string | `""` | no | Platform config path; falls back to `/etc/platformd/config.yaml` then `/etc/platformd/install.yaml` |
| `--uki` | | string | `""` | no | Live UKI path to replace; default is the host architecture's loader under `/boot/efi/EFI/BOOT` (`BOOTX64.EFI` or `BOOTAA64.EFI`) |
| `--verbose` | `-v` | bool | `false` | no | Verbose logging |
| `--debug` | | bool | `false` | no | Debug logging (implies verbose) |

Note that `--config` here is the **local** platform config path and is a
different flag from the root's `-c/--config`.

Pipeline — never-brick, in this order:

1. Resolve the kernel version, then the kernel image under `/boot`:
   `vmlinuz-fips` when `os.fips` is set, then `vmlinuz-<kver>`, then
   `vmlinuz-lts`.
2. Read the persisted kernel cmdline (`/etc/kernel/cmdline`). A missing or empty
   file is an error.
3. Resolve the DB signer: a `file://` DB key is read locally, otherwise the
   digest is signed in the KMS through the platform SDK. **It never generates a
   new DB key**, and it does not look for a key the installer generated unless
   `db.key-uri` is a `file://` URI that names it. The SDK client is opened only
   when `secure-boot.resign-mode` is exactly `remote`; unlike the control
   plane's sign endpoint, which treats an empty mode as remote, `uki-rebuild`
   opens no SDK client for an empty mode.
4. Rebuild the UKI with dracut.
5. Sign it as `<loader>.new`, verify the result against the DB certificate, and
   spot-check the freshly installed modules for signature trailers (a bounded
   sample, 16 files).
6. Only then swap atomically over the live UKI. The previous image is copied to
   `<loader>.prev` first (for example `BOOTX64.EFI.prev`); if that copy fails
   the command warns and still swaps.

Any failure aborts the swap, leaves the working UKI in place, and exits
non-zero so the kernel hook logs it. If `secure-boot.enabled` is false the
command logs "nothing to re-sign" and exits `0`.

```bash
# As the kernel hook invokes it
platformctl install uki-rebuild --kver 6.6.67-0-lts

# Newest installed kernel
platformctl install uki-rebuild
```

---

## 6. `platformctl iso module-signing-key`

Generate the stable platform kernel module-signing key consumed by the FIPS
kernel build via `CONFIG_MODULE_SIG_KEY`. This is a **separate trust root** from
UEFI Secure Boot.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--out` | string | `$HOME/.trusted-platform/secure-boot/module-signing-key.pem` | no | Output path for the key+certificate PEM bundle |
| `--key-bits` | int | `4096` | no | RSA modulus size; below 2048 is rejected |
| `--common-name` | string | `Trusted Platform Module Signing Key` | no | Certificate CommonName |
| `--organization` | string | `Trusted Platform` | no | Certificate Organization |
| `--country` | string | `US` | no | Certificate Country |
| `--valid-years` | int | `10` | no | Certificate validity in years |
| `--force` | bool | `false` | no | **Dangerous.** Overwrite an existing key |

```bash
# One-time, at the default operator location
platformctl iso module-signing-key

# At an explicit path on a build server
platformctl iso module-signing-key --out /secure/keys/module-signing-key.pem
```

The command prints the path, the certificate subject, the not-after date and
the SHA-256 fingerprint of the certificate.

**Back this key up.** Regenerating it orphans every module signed with the
previous key on already-built kernels, which is why an existing key is never
overwritten without `--force` (`ErrModuleKeyExists`). Keep it outside the
repository and outside any Docker build context; the builder copies it into
the build container, never into an image. The bundle is written `0600`, its parent directory `0700`.

**This verb ignores `-o/--output` format.** It writes coloured lines directly to
stdout rather than going through the `platformctl` printer, so `-o json`
produces the same human text. Treat its output as human-only.

---

## Machine-readable output

### `secure-boot enroll`

The global `-o json` or `-o yaml`, or `PLATFORMCTL_OUTPUT`, selects the format.
Both formats carry the same fields under the same names. Only the two
`install_db_` fields can be left out. The object is printed only when all gates of §2.2 pass and, with
`--commit`, the writes succeed. Otherwise the verb exits 1 and prints no such
object.

| Field | Type | Meaning |
|---|---|---|
| `dry_run` | boolean | `true` without `--commit`: nothing was written |
| `efivars_dir` | string | The efivarfs directory that was used (`--efivars`) |
| `uki_path` | string | The signed UKI that was checked (`--uki`) |
| `uki_verified` | boolean | The UKI is signed by the DB certificate. Always `true`, because a UKI that fails this check ends the verb with an error |
| `pk_subject` | string | Subject name of the PK certificate |
| `kek_subject` | string | Subject name of the KEK certificate |
| `db_subject` | string | Subject name of the DB certificate |
| `install_db_subject` | string | Subject name of the installer's certificate. Left out when `db` does not take one |
| `install_db_missing` | boolean | `true` when a machine with a disk has no `INSTALL-DB.crt`. Left out otherwise |
| `enrolled` | boolean | `true` when the variables were written; `false` on a dry run |
| `enroll_order` | array of strings | The order of the writes, always `db`, `KEK`, `PK`. A dry run shows it too |
| `post_setup_mode` | boolean | Setup Mode as read back after the writes. Always `false` on a dry run, where nothing is read back |
| `post_secure_boot` | boolean | Secure Boot state as read back after the writes. Always `false` on a dry run |
| `post_pk_present` | boolean | Whether a PK was found after the writes. Always `false` on a dry run |

Read the three `post_` fields only when `enrolled` is `true`. On a dry run they
say nothing about the firmware; use `secure-boot status` for that.

```json
{
  "dry_run": true,
  "efivars_dir": "/sys/firmware/efi/efivars",
  "uki_path": "/boot/efi/EFI/BOOT/BOOTX64.EFI",
  "uki_verified": true,
  "pk_subject": "CN=Example Platform Key,O=Example",
  "kek_subject": "CN=Example Key Exchange Key,O=Example",
  "db_subject": "CN=Example Signature Database Key,O=Example",
  "install_db_subject": "CN=Example Installer Key,O=Example",
  "enrolled": false,
  "enroll_order": [
    "db",
    "KEK",
    "PK"
  ],
  "post_setup_mode": false,
  "post_secure_boot": false,
  "post_pk_present": false
}
```

`secure-boot enforce` prints `already_enforced` (boolean) and puts the object
above under `enroll`. It leaves `enroll` out when Secure Boot was already
enforced.

---

## 7. Exit codes and output

All verbs follow the `platformctl` convention: `0` on success, non-zero on
failure. A failure is printed as one plain `Error: <message>` line on stderr,
whatever `--output` says; only results follow `--output`.
`--output json` is the form to parse; the `table` renderer is for humans and its
columns are not a stable interface. The exceptions are `install uki` (§4) and
`install uki-rebuild` (§5), which only write log lines, and
`iso module-signing-key` (§6), which prints human text only.
