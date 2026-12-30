# Trusted Platform ISO

> **Status: REFERENCE** · Last verified: 2026-12-27
> Building the installer ISO with `platformctl iso create`; the full flag reference is [cli.md](cli.md) §3.

The Trusted Platform ISO is built using the `platformctl iso` command, which provides a complete CLI for downloading, customizing, and building bootable Alpine Linux ISO images with platform-specific components.


> The Raspberry Pi is not installed from an ISO. Its factory SD-card image
> reuses this pipeline's media staging and the installer, run on the build
> host: see [docs/factory-image/](../factory-image/) and `make image-rpi`.

## Building the ISO

The `platformctl iso create` command performs all build steps in sequence:

1. Download Alpine Linux ISO with SHA256 verification
2. Extract ISO contents for customization
3. Generate Secure Boot keys (if enabled)
4. Customize with platform components (the `platformd` binary goes into the ISO).
   This step has two halves: `Customizer.StageMedia` lays down everything the
   installer reads from the media root (installer/initrd configuration, the
   pre-fetched apk repository for the target architecture, the platform
   binaries, platform configuration and CA bundle, dracut module, Secure Boot
   keys, FIPS artifacts, web UI), and the live-ISO half rewrites Alpine's
   initramfs and GRUB so the ISO boots straight into the autoinstaller. A disk
   image builder reuses `StageMedia` alone and supplies its own boot chain.
   Each extra package the image target names (the Raspberry Pi image names its
   boot firmware and smart-card packages; an ISO names none) must be in the
   mirror's APKINDEX, either as a package's own name or as a name a package
   provides (`cmd:<command>`, `so:<library>`, `pc:<module>`), as `apk add`
   accepts; the providing package is carried in the pre-fetched repository.
   A name the index neither has nor provides fails the build, since the node
   installs from that repository with no network.
5. Build final bootable ISO

The resulting install is an Alpine Linux operating system configured for Secure and Measured Boot using custom keys. The kernel is built with [EFI Stub](https://docs.kernel.org/admin-guide/efi-stub.html) which supports being booted directly from your system's UEFI.

Booting the kernel directly from UEFI bypasses the usual Shim and 2nd stage bootloader such as Grub or systemd-boot. This configuration reduces potential attack vectors during the boot process and quickly boots the operating system.


### Quick Start

```bash
# Create ISO with all defaults (uses VERSION file for version)
platformctl iso create

# Create ISO with custom work directory
platformctl iso create --work-dir /tmp/build

# Create FIPS-enabled ISO
platformctl iso create --fips

# Create ISO without Secure Boot
platformctl iso create --secure-boot=false
```


### Secure Boot on the installer media

**What is signed.** With `--secure-boot` and media signing, UEFI does not boot
GRUB. The build turns the entry the ISO's `boot/grub/grub.cfg` boots (its
`linux` kernel and command line, and its `initrd` files, joined in order when
there are several) into a unified kernel image. It signs that image with the
installer's own key and installs it as `efi/boot/bootx64.efi` and as the copy inside
the El Torito `efi.img` that firmware loads. The kernel, the initrd and the
command line are sections of that one signed image, so firmware in enforcing
mode verifies all three before the installer runs, and refuses that image if
it was changed after signing. The systemd stub, which is signed with the
installer's key too, comes from the build host only: the file its package manager
installed and checked (`/usr/lib/systemd/boot/efi/linuxx64.efi.stub`, or
`linuxaa64.efi.stub` for arm64; `systemd-efistub` on Alpine). It is never
taken from the media's prefetched `apks-prefetch/<arch>/` packages, whose only
check is an APKINDEX from the same mirror. A build host without the stub fails
the build with `UKIStubMissingError`, which names the missing file.

The entry made into the image is the one the menu boots: the entry the last
top-level `set default=N` (or bare `default=N`) names, wherever in `grub.cfg`
it is set, else the first. A default that is not an entry number of the menu
(a title, `saved`, a variable), or a `submenu`, is refused. Lines are read the
way GRUB reads them: quotes and backslash escapes are removed, and a `#` that
starts a word starts a comment. A command-line argument that still holds
whitespace, a quote or a backslash after that, which GRUB would pass
re-quoted, is refused, as is a GRUB variable (`$name`), which nothing expands
in a UKI.

**Which key.** The installer has a key of its own, `secure-boot.install-db`:
`INSTALL-DB.key` and `INSTALL-DB.crt` in the keys directory. The DB key signs
only the images that run, so a machine whose `db` holds `DB.crt` alone refuses
this medium. `iso create` generates the pair with the other keys when none is
configured and none is there. With `--generate-keys=false` a missing pair fails
the build with `InstallerKeyMissingError`, and one key for both uses fails it
with `OneKeyForBothUsesError`. The certificate is staged on the medium; the
private key is not. When the DB key is in a KMS, nothing is generated: name the
installer's `file://` key in `install-db`, or put the pair in the keys
directory, or the build fails with `InstallerKeyMissingError`. `iso create` and
`iso customize` have no KMS client, so they cannot sign with an `install-db`
key held in a KMS and stop. They also cannot read a DB certificate from the KMS:
put it in the keys directory as `DB.crt`, so that the build can compare the two
keys, or it fails with `DBCertificateUnreadableError`. Pin the certificate in
`db.cert-uri` (`kms://<ref>#sha256=<fingerprint>`) and the build refuses a
`DB.crt` that is another certificate; without a pin it cannot tell. See
[Key Structure](../firmware/secure-boot.md#key-structure).

If you add the installer's key to an existing key set, enroll `INSTALL-DB.crt`
on machines that enforce Secure Boot before you boot the new medium on them.

**What is not.** Only the boot chain is verified. The modloop, the apk
repository and the overlay the installer reads from the media after boot are
not covered by the firmware's check. The UEFI boot has no menu: the other
`grub.cfg` entries are not reachable, and the command line cannot be edited at
boot. A build without Secure Boot keeps the unsigned GRUB loader.

**Failure is fatal, deliberately.** A media-signing build whose bootloader
cannot be signed fails the build. Emitting the ISO instead would produce media
that firmware silently rejects at boot, which is the failure this signing
exists to remove.

**Firmware that ships enforcing with vendor keys.** If the target's firmware
enforces Secure Boot with keys you do not control, the installer's key is not
trusted by it and signing with that key does not help. The supported sequence
is:

1. put the firmware in Setup Mode (or disable Secure Boot) for the install;
2. boot the installer and let it stage the keys and sign the installed UKI;
3. enroll PK/KEK/DB and re-enable enforcement after the install.

Every subsequent boot is then a signed chain verified against keys the platform
owns. This is ordinary UEFI practice rather than a workaround, and it is an
explicit deployment step rather than something the ISO can do for you.

### Command Flags

Selected flags; [cli.md](cli.md) §3.1 lists them all.

| Flag | Default | Description |
|------|---------|-------------|
| `--alpine-version` | 3.22.2 | Alpine Linux version to download |
| `--mirror` | http://mirror.cs.odu.edu/alpine | Alpine Linux mirror URL |
| `--arch` | x86_64 | Target architecture, `x86_64` or `aarch64`. Selects the Alpine ISO and apk repository, the minirootfs, and the ELF machine every bundled binary must have — an `x86_64` `platformd` next to an `aarch64` build fails with `BinaryArchMismatchError`. FIPS builds are x86_64 only (the FIPS kernel and OpenSSL provider are container-built for that architecture). |
| `--platform-type` | server | Platform type: 'server' or 'client' |
| `--platform-config` | (none) | Path to platformd.yaml template (baked into ISO). When it and `--config-server` are both unset: `$PLATFORM_CONFIG_DIR/templates/single-node/default.yaml`; with `PLATFORM_CONFIG_DIR` unset, the in-tree public template `configs/platform/templates/single-node/default.yaml` |
| `--overrides` | (none) | Path to override YAML (deep-merged onto `--platform-config` template before baking) |
| `--config-server` | (none) | Base URL for dynamic config fetch at install time. Bakes `platform_config=<URL>` into kernel cmdline. See §Config Delivery Modes below |
| `--secure-boot` | true | Enable Secure Boot support. SINGLE SOURCE OF TRUTH for the baked config: the customize step forces `secure-boot.enabled` in the baked platform config to match this flag (adding a media-staged DB signing reference when the config carries none — an existing `db` ref and `resign-mode`, e.g. remote/KMS signing, are preserved untouched), so the ISO can never generate-and-enroll keys while shipping an unsigned UKI, or the reverse. A baked `secure-boot.enforce: true` additionally makes the build fail-closed on enrollment material: the staged media must carry the PK/KEK enrollment certificates the installer will enroll (validated as X.509, named by the baked `pk`/`kek` media cert-uris or the `PK.crt`/`KEK.crt` convention) — the installer warns past their absence at install time, so the build is the only gate against an enforce-requested node without enforcement. The override pass also mirrors `SecureBootConfig.Validate` for enforcing configs — `pk`/`kek` `key-uri` present with a `kms://` or `file://` scheme — so a config the target would deterministically reject fails the build instead; staged enrollment certificates may be PEM or DER (the installer parses both). Staging always REPLACES the ISO's `secure-boot-keys` directory (a stale private key from a previous build can never survive a switch to remote signing; a `--keys-dir` overlapping the staging directory is rejected before anything is removed), a media-signing build validates the staged DB pair as usable signing material — parseable key + certificate with matching public keys (`authenticode.LoadSigningPair`, the same loader the installer uses), not merely present files — and a remote/KMS-signing build never runs local key generation — neither in staging nor in the `iso create` Step-3 orchestration, which classifies the platform config's db reference first (`SecureBootRemoteSigning`): no local private signing key is needed or produced. A media-signing build also **boots UEFI into a signed unified kernel image** built from the entry the ISO's GRUB menu boots and signed with the installer's key (`INSTALL-DB`), so firmware already enforcing Secure Boot loads the installer (instead of refusing it with `Access Denied`) and verifies its kernel, initrd and command line — see *Secure Boot on the installer media* above |
| `--tpm-unseal` | true | Enable TPM auto-unseal |
| `--luks` | true | Enable LUKS encryption |
| `--fips` | false | Enable FIPS mode |
| `--fido2` | false | Enable FIDO2 security key support |
| `--keys-dir` | (none) | Secure Boot keys directory; unset means `secure-boot-keys` in the work directory |
| `--generate-keys` | true | Generate Secure Boot keys if they don't exist. A keys directory that holds a private key (`PK.key`, `KEK.key` or `DB.key`) but not all three certificates is refused, so an existing key is never replaced; with `--secure-boot=false` the build only warns and stages no Secure Boot keys |
| `--key-backend` | file | Key backend: file, software, pkcs11, tpm2, awskms, azurekv, gcpkms, vault |
| `--output` | auto-generated | Output ISO filename |
| `--webui` | (none) | Path to WebUI directory or tarball; unset means `public_html.tar.gz`, else a non-empty `public_html/`, in the current directory |
| `--work-dir` | work | Working directory for ISO operations |
| `--force` | false | Force rebuild even if files exist |
| `--debug` | false | Enable debug output |

The output filename defaults to `trusted-alpine-<version>-<arch>.iso`, or `trusted-alpine-<version>-<arch>-fips.iso` with `--fips`. `<version>` is the platform version, not Alpine's: `--platform-version`, else the `VERSION` file in the current directory, else `dev`.


## Individual Commands

`download`, `extract`, `customize` and `build` run the four steps of
`iso create` one at a time, locally ([cli.md](cli.md) §3.4, §4):

```bash
# Download Alpine ISO
platformctl iso download --version 3.22.2

# Extract ISO contents
platformctl iso extract --iso work/alpine-standard-3.22.2-x86_64.iso

# Customize ISO (integrates platform binaries and configuration)
platformctl iso customize --iso-dir work/iso \
  --platformd-binary ./platformd-static \
  --platformctl-static-binary ./platformctl-static \
  --platform-config configs/platform/templates/single-node/default.yaml \
  --keys-dir secure-boot-keys

# Build final bootable ISO
platformctl iso build --iso-dir work/iso --output trusted-platform.iso
```

An optional input left unset is not installed; one the build names that does
not exist fails it with `iso.MissingInputError`. No binary's path is inferred
from `platformd`'s ([cli.md](cli.md) §3.1).


### Download Command

Downloads Alpine Linux ISO with SHA256 checksum verification and resume support:

```bash
# Download default version
platformctl iso download

# Download specific version
platformctl iso download --version 3.21.0

# Download from specific mirror
platformctl iso download --mirror http://dl-cdn.alpinelinux.org/alpine

# Force re-download
platformctl iso download --force
```


### Build Command

Builds a UEFI-only bootable ISO image using xorriso:

```bash
# Build with default settings
platformctl iso build --iso-dir work/iso --output platform.iso

# Build with custom volume label
platformctl iso build --iso-dir work/iso --output platform.iso --label MY_PLATFORM
```

The command also writes the ISO's SHA-256 to `<output>.sha256`;
`--checksum=false` leaves that file out.

The ISO boots through UEFI only (the El Torito `boot/grub/efi.img`); there
is no legacy BIOS path. It is a GPT hybrid (`-isohybrid-gpt-basdat`), so the
same file boots from USB.


### Settings in a configuration file

`iso create` and `iso customize` read a YAML file given with `--config`. The
keys stand at the top level of the file. A key left out keeps its default, and
an unknown key is ignored without an error.

```yaml
platform-config-file: configs/platform/templates/single-node/default.yaml
pre-fetch: true
lockdown: true
apk-mirror: http://192.0.2.10:8080
```

```bash
platformctl iso create --config iso-build.yaml
```

The two commands combine the file with their flags in different ways, so read
the last column. "File only" means that no flag changes the value once a file
is given. This also holds for flags of `iso create` that have the same purpose:
with `--config` it ignores `--pre-fetch`, `--apk-mirror`, `--webui` and
`--key-backend`, and takes the file's value or the default below.

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `alpine-version` | string | `3.22.2` | Alpine Linux version. `iso create`: `--alpine-version` wins when it is not `3.22.2`. `iso customize`: file only |
| `alpine-mirror` | string | `https://dl-cdn.alpinelinux.org/alpine` | Alpine mirror the build downloads from. `iso customize`: file only. `iso create` uses `--mirror` and its default instead |
| `architecture` | string | `x86_64` | Target architecture, `x86_64` or `aarch64`. `iso create`: `--arch` wins when it is not `x86_64`. `iso customize`: file only |
| `output-iso` | string | (none) | Output ISO file name for `iso create`; `--output` wins. Unset means the generated name |
| `output-label` | string | `TRUSTED_PLATFORM` | Volume label the ISO's GRUB searches for. `iso customize`: file only, and `iso build --label` must name the same label. `iso create` always uses `TRUSTED_PLATFORM` |
| `work-dir` | string | `work` | Working directory for `iso create`; `--work-dir` wins when it is not `work`. `iso customize` always uses its `--work-dir` |
| `platform-config-file` | string | (none) | Platform configuration baked into the ISO. `iso create`: the file wins over `--platform-config` and `--overrides`. `iso customize`: `--platform-config` wins |
| `platformd-binary` | string | `platformd` beside `platformctl` | `platformd` to put on the ISO. It must exist. `iso create`: file only. `iso customize`: `--platformd-binary` wins |
| `platformctl-binary` | string | the running `platformctl` | `platformctl` to put on the ISO; `--platformctl-binary` wins |
| `platformctl-static-binary` | string | (none) | Static `platformctl` to put on the ISO; `--platformctl-static-binary` wins. Unset means none is installed |
| `webui-path` | string | (none) | Web UI directory or tarball to put on the ISO. File only |
| `ca-bundle-path` | string | (none) | CA bundle (PEM) to put on the ISO. `iso create`: `--ca-bundle` wins. `iso customize`: file only |
| `keys-dir` | string | `secure-boot-keys` in the work directory | Secure Boot keys directory; `--keys-dir` wins. It must exist when `generate-keys` is `false` |
| `generate-keys` | bool | `true` | Generate missing Secure Boot keys. `iso create` always uses `--generate-keys`. `iso customize` never generates keys; there `false` only makes a missing `keys-dir` an error |
| `key-backend` | string | `file` | Backend `iso create` generates the Secure Boot keys with; same values as `--key-backend`. File only |
| `secure-boot` | bool | `false` | Secure Boot support. `iso create` always uses `--secure-boot`. `iso customize`: file only |
| `tpm-auto-unseal` | bool | `false` | TPM auto-unseal. `iso create` always uses `--tpm-unseal`. `iso customize`: file only |
| `luks-tpm-only` | bool | `false` | LUKS encryption, unlocked without a password fallback. `iso create` always uses `--luks`. `iso customize`: file only |
| `fips` | bool | `false` | FIPS mode, `x86_64` only. `iso create` always uses `--fips`. `iso customize`: file only |
| `enable-fido2` | bool | `false` | FIDO2 security key support. `iso create` always uses `--fido2`. `iso customize`: file only |
| `tpm-auto-upgrade-seal` | bool | `true` | Pass `--tpm-auto-upgrade-seal` to the installer when it runs without a configuration file. File only |
| `lockdown` | bool | `false` | Turn on kernel lockdown in `confidentiality` mode. File only |
| `root-fs` | string | `lvm` | Root filesystem layout, `lvm` or `ext4`. File only |
| `network-served` | bool | `false` | Leave private Secure Boot keys off the media, for media served over a network. The build fails when the media itself would have to carry the signing key. File only |
| `pre-fetch` | bool | `false` | Put all packages on the ISO for an offline installation. `iso create`: file only, so set `true` to keep what the command does without a file. `iso customize` always uses `--pre-fetch` (default `true`) |
| `apk-mirror` | string | (none) | Package mirror the node uses at install time when it has no install media. Unset means the public Alpine mirror. File only |
| `platform-apk-dir` | string | (none) | Directory with the strongSwan packages to put on the ISO. `iso create`: `--platform-apk-dir` wins. `iso customize`: file only. The file must also set `pre-fetch: true`, and `platform-config-file` when it sets `config-server-url` |
| `config-server-url` | string | (none) | Base URL the node fetches its configuration from. `iso create`: `--config-server` wins. `iso customize`: file only |
| `bootstrap-strategy` | string | (none) | Trust bootstrap strategy: `dane`, `noise`, `spki` or `auto`. `iso create`: `--bootstrap-strategy` wins when it is not `auto`. `iso customize`: file only |
| `bootstrap-dns` | string | (none) | DNS server for DANE TLSA lookups. `iso create`: `--bootstrap-dns` wins. `iso customize`: file only |
| `bootstrap-noise-key` | string | (none) | Noise server public key, hex-encoded. `iso create`: `--bootstrap-noise-key` wins. `iso customize`: file only |
| `bootstrap-spki-pin` | string | (none) | SHA-256 SPKI pin of the server certificate. `iso create`: `--bootstrap-spki-pin` wins. `iso customize`: file only |
| `debug` | bool | `false` | Debug output of `iso customize`; `--debug` turns it on too. `iso create` always uses `--debug` |

The `bootstrap-*` keys take effect only together with a config server.


## Installation Profiles

The `platformctl iso profile` verbs run locally ([cli.md](cli.md) §4):

```bash
# List available profiles
platformctl iso profile list

# Show profile details
platformctl iso profile show production

# Generate configuration from profile
platformctl iso profile generate --profile production --output prod.yaml

# Validate a configuration file
platformctl iso profile validate myconfig.yaml
```

### Built-in Profiles

| Profile | Description |
|---------|-------------|
| `dev` | Development workstation with debug enabled and relaxed security |
| `production` | Production server with balanced security and integrity lockdown |
| `fips` | FIPS mode and integrity lockdown |
| `production-hs` | High-security production with FIPS and confidentiality lockdown |


## Testing the ISO

The `platformctl iso test` command provides QEMU-based testing with software TPM support.


### QEMU / KVM

```bash
# Test ISO installation
platformctl iso test install --iso trusted-alpine-1.0.0-x86_64.iso

# Test first boot after installation
platformctl iso test firstboot --disk alpine-platform-installed.qcow2

# Test normal boot
platformctl iso test boot --disk alpine-platform-installed.qcow2

# Run all tests sequentially
platformctl iso test all --iso trusted-alpine-1.0.0-x86_64.iso
```

### Test Command Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--disk` | alpine-platform-installed.qcow2 | Path to qcow2 disk image |
| `--disk-size` | 10G | Disk size (e.g., 2G, 10G, 20G) |
| `--disk-cache` | writethrough | QEMU disk cache mode (`writethrough`, `writeback`, `none`, `unsafe`, `directsync`); nested-virt hosts should use `unsafe` or `writeback` |
| `--memory` | 8192 | RAM in MB |
| `--cpus` | auto | Number of CPU cores |
| `--secure-boot` | true | Enable UEFI Secure Boot |
| `--fido2` | false | Enable FIDO2/CanoKey device emulation |
| `--fido2-mode` | canokey | FIDO2 mode: canokey, u2f-emulated, or u2f-passthru |
| `--network` | auto-detected | Network mode: user, bridge, or none |
| `--timeout` | 0 (none) | Stop QEMU and the software TPM and fail when the guest has not powered off within this duration (per VM run); headless runs set it |


### UEFI / OVMF

Secure Boot keys are enrolled into the OVMF_VARS UEFI NVRAM file using native Go code in the `pkg/uefi` and `pkg/qemu` packages.


## Booting the OS

The installer writes the signed UKI (kernel with EFI stub, initramfs and cmdline) to the default EFI location `/EFI/BOOT/BOOTX64.EFI` (`BOOTAA64.EFI` on arm64) and registers it as a UEFI boot entry. Firmware that honors the default path boots it without that entry.


### Bare Metal

If your UEFI system does not automatically load the default bootx64.efi path, you will need to set the path manually. Refer to your motherboard documentation on how to access your UEFI firmware interface to set the boot entry.


### Direct Kernel Boot

QEMU supports [Direct Kernel Boot](https://qemu-project.gitlab.io/qemu/system/linuxboot.html) which is very useful for fast Linux kernel testing.


## Config Delivery Modes

`platformctl iso create` supports four config-delivery modes. Pick based
on your deployment topology. What the orchestrator publishes per MAC is
`docs/bootstrap/architecture.md` (Phase 3 · Control plane).

### 1. Default baked (no flags)

```
platformctl iso create
```

Template: `$PLATFORM_CONFIG_DIR/templates/single-node/default.yaml`
(CP + GW collocated, reference-architecture defaults). With
`PLATFORM_CONFIG_DIR` unset it is the in-tree
`configs/platform/templates/single-node/default.yaml`, which carries
public example values only. With it set, a missing template fails the
build (the error names the variable and the path) instead of falling
back to the in-tree or legacy standalone templates.
Merged config is written to `/media/cdrom/configs/installer.yaml`
inside the ISO. Installer reads it at PRIO 2 of the autoinstall
priority chain. Good for single-node deploys.

Inputs:

| Variable | Purpose | Default | Required | Source |
|---|---|---|---|---|
| `PLATFORM_CONFIG_DIR` | Platform config root whose `templates/` tree supplies the default and role templates (`iso create`, `diskimage create`) | `configs/platform` (public example values) | No; a set value must hold the template | The operator's own configuration tree |

### 2. Custom baked

```
platformctl iso create \
  --platform-config <template> \
  [--overrides <site.yaml>]
```

Same as default but uses the specified template, optionally
deep-merged with an override file. Produces a role-specific ISO
for multi-node deployments that pre-build one ISO per role.

### 3. Dynamic fetch

```
platformctl iso create \
  --config-server http://deployer.lan:8080/config/mac
```

Bakes `platform_config=<URL>` into the kernel cmdline. No config
baked into ISO. At install time, `autoinstall.sh` discovers the
local MAC and fetches `<URL>/<mac-dashed>/installer.yaml` from the
bootstrap orchestrator's pxeboot HTTP server. A single ISO installs
CP, GW, and compute correctly — role selection is MAC-keyed.

### 4. Hybrid (dynamic + baked fallback)

```
platformctl iso create \
  --config-server http://deployer.lan:8080/config/mac \
  --platform-config <template> \
  [--overrides <site.yaml>]
```

Both mechanisms enabled. Install-time PRIO 1 tries dynamic fetch
first; if no source answers, PRIO 2 uses the baked config.

### Install-time priority chain

```
Kernel cmdline has platform_config=<URL>?
  yes → PRIO 1: GET <URL>/<mac>/installer.yaml, then <URL>?mac=<mac>
         usable body → use fetched config
         otherwise → fall through
  no  → skip PRIO 1

No config yet, and the cmdline has platform_debug_sink=<sink>?
  yes → PRIO 1b: GET http://<sink>/config/mac/<mac>/installer.yaml

PRIO 2: /media/cdrom/configs/installer.yaml exists? → use it
PRIO 3: no config → install with the built-in defaults (tests only)
```

See [autoinstall.md](autoinstall.md) §2 for the detail.

---

## Network Zone Identity

**No build path calls this.** `Customizer.EmbedDeviceProfileNetworkConfig`
has no caller outside its tests, so neither `iso create` nor `iso
customize` writes the artifacts below. When it is called with a device
profile, the ISO customizer bakes the SDN zone name into every
network artifact so the installed OS knows its zone at firstboot without
querying an external API.

### Zone sources

Each `NetworkPhaseConfig` in the device profile's `networks:` map carries an
optional `zone:` field. For the trusted (post-enrollment) phase,
`GetPostEnrollmentNetworkConfig()` applies the profile-level `zone:` field as
a fallback when the per-network `zone:` is absent.

### Baked artifacts

`EmbedDeviceProfileNetworkConfig` (`pkg/iso/customize_profile.go`)
writes the following zone-aware artifacts into the ISO overlay
(`<overlay>/etc/platformd/network/`):

| File | Content |
|------|---------|
| `provisioning.yaml` | `NetworkPhaseConfig` YAML; includes `zone:` when non-empty |
| `admitted.yaml` | `NetworkPhaseConfig` YAML of the post-enrollment phase; includes `zone:` when non-empty |
| `quarantine.yaml` | `NetworkPhaseConfig` YAML; includes `zone:` when non-empty |
| `network.env` | Shell-sourceable env file; always declares `TP_NETWORK_ZONE` |

The systemd-networkd stubs at `<overlay>/etc/systemd/network/10-eth0-<phase>.network`
carry a comment header `# trusted-platform-zone: <zone>` when the zone is
known (systemd-networkd has no native zone concept; the comment is the
correct vehicle).

### `TP_NETWORK_ZONE`

`TP_NETWORK_ZONE` is set to the admitted phase's zone name in
`/etc/platformd/network/network.env`. The value is the SDN zone
the device operates in after successful enrollment (e.g. `"control-plane"`).
Nothing on the image reads the file: platformd fetches the profile and activates with the
TPM-resident IDevID ([device architecture §4.4](../device/architecture.md#44-activation-identity-becomes-network-access)).

`TP_NETWORK_ZONE` is NOT a kernel cmdline parameter — it does not appear
in the kernel cmdline and is not listed in `docs/reference/kernel-cmdline.md`.
It exists only in the baked artifact. The profile that platformd fetches over
mTLS with the TPM-resident IDevID (`GET /api/v1/device/profile`) carries no
zone: its `admittedNetwork` object holds `vlan`, `useDHCP`, `staticIP`,
`gateway` and `dns`.

### Missing zone semantics

When neither the `NetworkPhaseConfig.Zone` field nor the profile-level
`DeviceProfile.Zone` carries a value, the baked `network.env` declares
`TP_NETWORK_ZONE=""` (empty string). This is consistent with how missing VLAN
IDs are emitted as `0` rather than treated as an error — no error is returned
and the artifact is still written.

---

## Makefile Integration

One Makefile target wraps the CLI:

| Makefile Target | CLI Command |
|-----------------|-------------|
| `make isos` | `bin/platformctl iso create --output bin/$(ISO_NAME)` |
