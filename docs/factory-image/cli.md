# Factory Image — CLI

> **Status: NORMATIVE** · Scope: `platformctl diskimage` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> The verbs and flags are defined in `pkg/cli/commands/diskimage/`.

---

## 1. Command group

```
platformctl diskimage            Factory disk images (Raspberry Pi SD card, QEMU virt)
platformctl diskimage create     Build a factory disk image
platformctl diskimage netboot    Build the netboot media the bootstrap container serves
platformctl diskimage rpi-eeprom-hsm Sign an EEPROM digest through the fleet KMS key
platformctl diskimage inspect    Report an image's partitions, EFI partition contents and UKI
platformctl diskimage assemble   (hidden) Run the installer against a loop-mounted image
platformctl diskimage netboot-initfs (hidden) Netboot initramfs + modloop for a platform-built kernel
platformctl diskimage diskless-root (hidden) Squashfs root + dm-verity tree for diskless media
platformctl diskimage test       Boot a factory image under emulation
platformctl diskimage test boot  Boot an image (interactive console, or wait for a serial milestone)
```

The verbs run on a build host without a running daemon, with these exceptions,
which reach platformd's KMS and CA clients through the root context
(`--context`, `--transport`, `--server`):

- `create` and `netboot`, when the platform config names a `kms://` Secure Boot
  key;
- `create` with `--manifest-key`, and `netboot` with `--fleet-key`;
- `rpi-eeprom-hsm`, always.

In every other case the root connection flags are accepted and have no effect.
Exit status is `0` on success and non-zero on any error, with the typed error
message on stderr ([engineering.md §4](engineering.md#4-error-semantics)).
Output is plain text; `--output` on the root command does not apply.

The Makefile wraps the common invocations ([user.md](user.md)): `make
image-rpi`, `make image-rpi-qemu`, `make image-rpi-xz`, `make rpi-sdcard`,
`make uboot-build`, `make virt-kernel-build` / `virt-kernel-verify` /
`virt-kernel-clean` (the stand-in's kernel), and the suites `make
integration-test-diskimage` (layout, U-Boot console, emulated first boot)
and `make integration-test-diskimage-userspace` (the aarch64 daemon in an
arm64 container against a host swtpm).

## 2. `platformctl diskimage create`

Builds an image end to end: preflight, Secure Boot keys, U-Boot (built or
located), media staging, boot firmware, and the assemble step inside the
assemble container, which runs at the build host's platform (for a foreign
target it runs the host-architecture installer at
`/installer/platformctl-static`). Prints the image path, SHA-256, size, the
U-Boot binary used, the measurement manifest (its path and whether it was
registered, or `none` with the reason) and the staged media directory.

### Build flags

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--target` | string | `rpi` | `rpi` or `qemu-virt` |
| `--model` | string | `rpi4` for `rpi` | `rpi4`, `rpi400`, `cm4`, `rpi3b+`, `rpi5` (experimental) | <!-- lab-string-ok: Raspberry Pi model name, not a lab host -->
| `--role` | string | | dedicated-profile role for `--target rpi`: builds `configs/platform/templates/dedicated/raspberrypi/<model>/<role>.yaml` (today `compute` on `rpi4`, and on `rpi5` as an experimental template; `control-plane` on `cm4` and `rpi4`, and on `rpi5` as an experimental template; `gateway` on `rpi4`). Empty builds the single-node image. Refused with `ErrRoleTemplate` beside `--platform-config`, on `qemu-virt`, for a model the builder does not know, or when that file does not exist; there is no fallback |
| `--size` | int | `4096` | image size in MB; minimum `2048` |
| `--output` | string | `<work-dir>/trusted-platform-<target>.img` | output image path |
| `--binaries-dir` | string | `aarch64/` next to the running binary | directory holding the target-architecture `platformd`, `platformctl`, `platform-initrd`, `gatewayd`; its `platformctl-static` (or, when it has none, its static `platformctl`) is the media's `platformctl-static` |
| `--manifest-key` | string | | `kms://` reference of the key that signs the measurement manifest `<image>.corim` beside the image (see below); empty writes no manifest |
| `--manifest-cert` | string | the `--manifest-key` id | `kms://` reference of that key's certificate on the platform CA; `kms://<ref>#sha256=<fingerprint>` pins it (§2a) |
| `--register` | bool | `false` | register the signed manifest in the reference-values store; `create` has no connection to the store, so with Secure Boot on it refuses the flag before it builds |
| `--seed-trust-key` | string | | PEM file with the public key the image's nodes check their seed against, two keys for a hybrid seed (see below); required for a FIPS build |
| `--builder-image` | string | `trusted-platform-diskimage-builder` | assemble container image repository, without a tag or digest (a registry port such as `registry:5000/foo` is fine; `foo:latest` and `foo@sha256:…` are rejected); tagged `:<arch>` (host arch for assemble, target arch for netboot-initfs and diskless-root) so each platform has its own image |
| `--builder-dir` | string | `build/docker/diskimage-builder` | assemble container build context |
| `--container-runtime` | string | `docker` | container runtime binary |
| `--uboot-dir` | string | | prebuilt U-Boot artifacts; skips the U-Boot build |
| `--uboot-builder-dir` | string | `build/docker/uboot-builder` | U-Boot builder build context |
| `--uboot-output-dir` | string | `<uboot-builder-dir>/output` | U-Boot builder output directory |
| `--virt-kernel-dir` | string | | prebuilt virt kernel artifacts for `qemu-virt` (skips the kernel build) |
| `--virt-kernel-builder-dir` | string | `build/docker/virt-kernel-builder` | virt kernel builder context |
| `--virt-kernel-output-dir` | string | `<virt-kernel-builder-dir>/output` | where the built kernel lives (`make virt-kernel-build`) |
| `--virt-kernel-cache-volume` | string | `trusted-platform-virt-kernel-src` | docker volume caching the kernel tarball |
| `--uboot-cache-volume` | string | `trusted-platform-uboot-src` | docker volume caching the U-Boot tarball |
| `--skip-preflight` | bool | `false` | skip the build-host checks (binfmt, container runtime, kernel modules) |

### Media flags (shared with `iso create`)

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--platform-version` | string | the `VERSION` file, else `dev` | platform version baked into the image |
| `--alpine-version` | string | `3.22.2` | Alpine Linux version |
| `--mirror` | string | `http://mirror.cs.odu.edu/alpine` | Alpine mirror used for the build-time pre-fetch |
| `--apk-mirror` | string | | install-time apk mirror baked into the kernel cmdline |
| `--platform-config` | string | auto-detected | platform config template baked into the image (the `--role` template when one is given; otherwise `configs/platform/templates/single-node/raspberrypi/<model>/default.yaml` when present, else `configs/platform/templates/single-node/default.yaml`) |
| `--overrides` | string | | override YAML deep-merged onto `--platform-config` (requires it) |
| `--platform-apk-dir` | string | | strongSwan builder output (`make strongswan-build`) whose apks the media carries and installs for the overlay's IPsec transport; refused without `--pre-fetch` |
| `--platform-type` | string | `server` | `server` or `client` |
| `--secure-boot` | bool | `true` | enable Secure Boot; the keys are preseeded into U-Boot |
| `--tpm-unseal` | bool | `true` | enable TPM auto-unseal |
| `--luks` | bool | `true` | enable LUKS encryption |
| `--fido2` | bool | `false` | enable FIDO2 security key support |
| `--keys-dir` | string | `<work-dir>/secure-boot-keys` | Secure Boot keys directory (`PK`, `KEK`, `DB`) for references that are not `kms://`. `kms://` references in the platform config are resolved through the platform context (`--context`); the command connects only when one is present |
| `--generate-keys` | bool | `true` | generate Secure Boot keys if they do not exist |
| `--key-backend` | string | `file` | `file`, `software`, `pkcs11`, `tpm2`, `awskms`, `azurekv`, `gcpkms`, `vault` |
| `--ca-bundle` | string | | CA bundle PEM to embed for the client trust store |
| `--ca-key-algorithm` | string | | CA key algorithm filter: `rsa`, `ecdsa`, `ed25519`; empty means all |
| `--webui` | string | | web UI directory or tarball |
| `--work-dir` | string | `work` | working directory |
| `--pre-fetch` | bool | `true` | pre-download every package into the media; required, the container installs offline |
| `--debug` | bool | `false` | debug output (also passed to the assemble step) |
| `--verbose` | bool | `false` | verbose output |

Templates are read from `configs/platform/templates/` in the working directory,
or from `$PLATFORM_CONFIG_DIR/templates/` when that variable is set. When it is
set and the template is not there, the build fails
(`ErrPlatformTemplateMissing`); it does not fall back to the working directory.

No flag is required, except `--seed-trust-key` for a FIPS build. `--binaries-dir` must contain `platformd`
(`ErrBinariesNotFound` otherwise — run `make rpi-binaries`). `--overrides`
without a `--platform-config` (explicit or auto-detected) is an error.

### The seed trust key

`--seed-trust-key` takes a path on the build host. The build copies the public
keys onto the media and names that copy in the baked platform config
(`seed-trust-key: /media/cdrom/configs/seed-trust.pem`), in place of a path the
config names itself. The installer signs the keys' digests into the kernel
command line, where they are measured
([seed-trust-measurement](../seed-trust-measurement/README.md)).

Refused before the build starts:

- a file that cannot be read, or that holds anything beside one or two public
  keys, a private key included; the error names the file;
- no flag, when the platform config turns FIPS on or names a `seed-trust-key`
  itself (`ErrSeedTrustKey`).

`make image-rpi` and `make image-rpi-qemu` pass the flag. They take the file
`DISKIMAGE_SEED_TRUST_KEY` names. Without it they make a new test key for each
build and leave its public half in `<image>.seed-trust.pem`; the private half is
not kept, so no seed can be signed for such an image.

### The measurement manifest

With Secure Boot on, the build computes the PCR values the image will produce.
`--manifest-key` signs them into `<image>.corim`, the file a verifier imports as
reference values ([architecture.md §8](architecture.md)).
The platform is reached, and the key and its certificate are checked, before the
build starts:

- a reference that is not `kms://` is refused (`ManifestKeyRefError`);
- the key must be ECDSA on P-256, P-384 or P-521; an RSA key is refused
  (`ErrKMSPSSUnsupported`);
- the certificate must chain to a platform root and be valid for code signing.

Without `--manifest-key` the image is measured and no manifest is written. With
Secure Boot off the image is not measured, and `--manifest-key` signs nothing.

### Examples

```sh
# Raspberry Pi 4 image with the defaults
platformctl diskimage create --target rpi --model rpi4 --output bin/trusted-platform-rpi.img

# A Raspberry Pi 4 compute node of the dedicated profile, joining an x86 control plane
platformctl diskimage create --target rpi --model rpi4 --role compute --overrides node.yaml \
  --ca-bundle cp-ca.pem --output bin/trusted-platform-rpi4-compute.img

# A Compute Module 4 image, larger card, prebuilt U-Boot, keys from a fixed directory
platformctl diskimage create --target rpi --model cm4 --size 8192 \
  --uboot-dir build/docker/uboot-builder/output --keys-dir "$HOME/.trusted-platform/secure-boot" \
  --output bin/trusted-platform-cm4.img

# The QEMU virt stand-in the integration suite boots
platformctl diskimage create --target qemu-virt --output bin/trusted-platform-qemu-virt.img

# Custom platform config with per-node overrides (for example seal-pcrs: [0, 4, 7, 9])
platformctl diskimage create --platform-config configs/platform/templates/single-node/default.yaml \
  --overrides node.yaml --output bin/node-01.img

# A signed measurement manifest, bin/trusted-platform-rpi.img.corim, beside the image
platformctl diskimage create --target rpi --model rpi4 \
  --manifest-key kms://release-signer --output bin/trusted-platform-rpi.img
```

## 2a. `platformctl diskimage netboot`

Builds a netboot media build (`container.NetbootMedia`, layout in
[engineering.md §6](engineering.md)): one media set per architecture and board
— `x86_64`, `aarch64-rpi`, `aarch64-virt` — plus the Raspberry Pi TFTP tree,
the db-signed arm64 iPXE, and — with `--diskless` — the diskless root and its signed
boot image of every set that installs a target image.
`bootstrap.yaml`'s `deployer.netboot_media_dir`
points at the output. It takes every **Media** flag of `create`, and these
**Build** flags: `--builder-image`, `--builder-dir`, `--container-runtime`,
`--skip-preflight`, the four `--uboot-*` flags and the four `--virt-kernel-*`
flags. One `--platform-config` bakes into every set (default
`single-node/default.yaml`); the node's own config, fetched per MAC, replaces it
at install. It also takes:

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--output` | string | `<work-dir>/netboot-media` | output directory; replaced |
| `--cache-dir` | string | `<output>.cache/alpine` | pinned Alpine netboot releases |
| `--x86-binaries-dir` | string | next to this binary | x86_64 `platformd`, `platformctl`, `platformctl-static`, `platform-initrd`, `gatewayd` |
| `--arm64-binaries-dir` | string | `aarch64/` next to this binary | the arm64 set |
| `--ipxe` | string | `build/docker/ipxe-builder/output/bin-arm64-efi/snponly.efi` | the arm64 iPXE to sign (`make ipxe-build`; checked against its `SHA256SUMS`) |
| `--x86-ipxe` | string | `build/docker/ipxe-builder/output/bin-x86_64-efi/ipxe.efi` | the x86-64 iPXE to sign when an x86_64 set is built (`make ipxe-build` on an x86-64 host; checked against its `SHA256SUMS`). An absent default is left out with a logged warning; any other absent path is an error |
| `--model` | string | `rpi4` | board the TFTP tree's `config.txt` is written for |
| `--sets` | strings | all | sets to build; an unknown name is `ErrUnknownMediaSet` |
| `--diskless` | bool | `false` | also build the diskless root: `rootfs.squashfs` and `rootfs.verity` in the set, and `cdrom/diskless/manifest.json` (+ `.sig`) signed by the DB key, and `diskless.efi`, the DB-signed image that boots that root; needs Secure Boot, a platform version and `--boot-server-url`. With no `--sets`, sets that have no diskless image (x86_64) are left out of the defaults with a logged notice; naming one in `--sets` fails with `UnsupportedDisklessSetError` |
| `--boot-server-url` | string | `""` | the boot server's address as nodes reach it, `http://<host>:<port>` (or `https`), with no path or user; signed into every `diskless.efi` as where its root is served. Required with `--diskless`: a missing or other address is a `BootServerURLError` before anything is built |
| `--fleet-key` | string | `""` | `kms://` reference of the RSA-2048 fleet key that signs the Pi's HTTP `boot.sig`; turns HTTP boot on (needs the `aarch64-rpi` set and a board with an EEPROM, not the 3B+) |
| `--fleet-cert` | string | the `--fleet-key` id | `kms://` reference of the fleet key's certificate, which carries its public key; `kms://<ref>#sha256=<fingerprint>` pins it |
| `--source-date-epoch` | int | for `--diskless`, `$SOURCE_DATE_EPOCH`; for `boot.sig`, now | the build time as a Unix time: the diskless root's every timestamp and, with the platform version, its verity salt, and `boot.sig`'s `ts`; with `--diskless`, missing or invalid is `ErrSourceDateEpoch` |
| `--target-soc` | string | `""` | optional `boot.sig` `target-soc` (`2711` or `2712`); omitted by default for fleet `boot.img` |

`--fleet-cert` and `--target-soc` without `--fleet-key`, and
`--source-date-epoch` without `--fleet-key` or `--diskless`, are an
`ErrHTTPBootFlags`. A non-`kms://` `--fleet-key` is refused (the fleet
key never exists as a file).

**Pin the fleet certificate.** `--fleet-cert kms://rpi/fleet#sha256=<fingerprint>`
signs only if the certificate the CA returns has that SHA-256 fingerprint of
its DER — the value `platformctl ca sign-csr` and `ca certificate` print as
"SHA-256 Fingerprint", with or without colons, in either case. Any other
certificate under the reference is a `CertPinError` and nothing is signed; a
malformed pin is a `CertPinFormatError`. `rpi-eeprom-hsm` takes the same
form. With `--fleet-key` the build also writes
`http-boot/{boot.img,boot.sig,pubkey.bin}`, verifies them as the bootloader
does, and prints the OTP customer key hash, the EEPROM settings `HTTP_HOST`,
`HTTP_PATH` and `SIGNED_BOOT=1`, and the size of `boot.img`. The hash is what an operator burns into
OTP - **irreversible**; the runbook is
[user.md](user.md#provision-a-fleet-signed-http-boot).

**Secure Boot keys must be in the KMS.** A set is served over HTTP, so it
never carries a private key: with `--secure-boot` the platform config's
`secure-boot.db` must be a `kms://` reference (`resign-mode: remote`), reached
through the platform context (`--context`); a file DB key is refused. With
Secure Boot off, no key is generated and only public certificates are staged.

```sh
make netboot-media                                   # builds every input, then:
platformctl diskimage netboot --output bin/netboot-media \
  --x86-binaries-dir bin --arm64-binaries-dir bin/aarch64 \
  --uboot-output-dir build/docker/uboot-builder/output \
  --virt-kernel-output-dir build/docker/virt-kernel-builder/output
```

## 2b. `platformctl diskimage rpi-eeprom-hsm FILE`

Signs `FILE` through the same KMS signer used for Raspberry Pi HTTP `boot.sig`
and prints the raw RSA signature as lowercase hex on stdout. It exists for
upstream `rpi-eeprom-digest -H`, which invokes the wrapper as
`<wrapper> -a rsa2048-sha256 <file>`.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--fleet-key` | string | required | `kms://` reference of the RSA-2048 fleet signing key |
| `--fleet-cert` | string | the `--fleet-key` id | `kms://` reference of the fleet certificate/public key; `#sha256=<fingerprint>` pins it (§2a) |
| `-a`, `--algorithm` | string | `rsa2048-sha256` | upstream HSM-wrapper algorithm; other values are refused |

```sh
RPI_EEPROM_FLEET_KEY=kms://rpi/fleet \
  scripts/rpi-eeprom-kms-hsm-wrapper.sh -a rsa2048-sha256 bootconf.txt
```

## 3. `platformctl diskimage inspect IMAGE`

Reports an image without mounting it and without privilege: the MBR and the
LUKS2 header are read in Go; the EFI partition is listed with mtools
(`mdir`, `mcopy` must be installed). One positional argument, no flags.

Output: the partition table (`p1 type=0x0c start=... sectors=... (N MB)
boot`), whether p1 is a FAT32 ESP, whether p2 is LUKS2, whether
`tpm2/installer.luks` is still present (the image has not had its first
boot), whether the `EFI/TRUSTED_PLATFORM/PROVISIONED` sentinel exists, the
UKI path with its COFF machine (`0xaa64` for aarch64) and whether it carries
an Authenticode signature, the Raspberry Pi `config.txt`, and every file on
the ESP. `--output json` and `--output yaml` print the same facts as one
document.

```sh
platformctl diskimage inspect bin/trusted-platform-rpi.img
```

## 4. `platformctl diskimage test boot`

Boots a factory image on the QEMU virt machine with a software TPM: U-Boot
(`qemu_arm64/u-boot.bin`) as `-bios`, the image as a raw virtio disk, a
swtpm behind `tpm-tis-device`, user-mode networking. It is `pkg/diskimage.Boot`
behind the flags; the integration suite and a CI job use the same function.
The image is copied into the work directory before boot unless `--in-place`
is given, because the first boot changes it (firstboot seals the LUKS key
and wipes `installer.luks`). The TPM state under `<work-dir>/tpm` is kept
between boots, so a second boot of the same disk unseals what the first
sealed.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--image` | string | `bin/trusted-platform-qemu-virt.img` | image to boot |
| `--in-place` | bool | `false` | boot the image itself, not a copy |
| `--uboot` | string | `build/docker/uboot-builder/output/qemu_arm64/u-boot.bin` | U-Boot passed as `-bios` |
| `--work-dir` | string | `work/diskimage-test` | TPM state, sockets, the working copy |
| `--memory` | int | `2048` | guest RAM in MB |
| `--cpus` | int | up to 4 | guest CPUs |
| `--serial-log` | string | | write the serial transcript here instead of the terminal |
| `--console-socket` | string | | also expose the console on this unix socket (`harness.Console`) |
| `--expect` | string | | return once this text appears in `--serial-log` (requires it) |
| `--timeout` | duration | `45m` | give up waiting for `--expect` (TCG emulation is slow); no effect without it |
| `--forward` | `host:guest[/tcp\|/udp]` | | user-mode port forward, repeatable |
| `--debug` | bool | `false` | QEMU and swtpm debug output |

Without `--serial-log` the console is interactive on the terminal (`Ctrl-A X`
quits QEMU). Errors are `BootError{Step}`: a missing image or firmware, a
swtpm that did not start, a VM that did not start, or a milestone that did
not appear before `--timeout` (the error carries the tail of the transcript).
An invalid `--forward` is `ErrInvalidPortForward` before anything starts.

```sh
# interactive first boot of the QEMU stand-in
platformctl diskimage test boot

# unattended: return once platformd is up, keep the transcript
platformctl diskimage test boot --serial-log work/diskimage-test/boot1.log \
  --expect "platformd ready" --forward 18443:8443

# second boot of the same disk and TPM state
platformctl diskimage test boot --image work/diskimage-test/disk.img --in-place \
  --serial-log work/diskimage-test/boot2.log --expect "Successfully unlocked"
```

## 5. `platformctl diskimage assemble` (hidden)

The in-container step `create` runs; it is hidden from `--help` and not
meant for direct use. It creates the sparse image, attaches it as a loop
device, runs the installer with the install target `image` and the boot
firmware `uboot`, and detaches. It needs root, a loop device and the media at
`/media/cdrom`.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--config` | string | | installer configuration YAML (`installer.Config`) |
| `--platform-config` | string | | platform configuration YAML, converted the way the live installer converts it |
| `--output` | string | | image path to create (required) |
| `--size` | int | `4096` | image size in MB; minimum `2048` |
| `--debug` | bool | `false` | debug output |

Exactly one of `--config` and `--platform-config` is required
(`ErrConfigRequired` otherwise). `create` always passes
`--platform-config /media/cdrom/configs/installer.yaml`.

```sh
# what create runs inside the assemble container (host platform; for a foreign
# target the binary is /installer/platformctl-static, the host-architecture one)
platformctl-static diskimage assemble --platform-config /media/cdrom/configs/installer.yaml \
  --output /work/trusted-platform-rpi.img --size 4096
```

## 5a. `platformctl diskimage netboot-initfs` (hidden)

The in-container step of a netboot media build for a set on a platform-built
kernel (`netboot.ARM64VirtSet`, the QEMU virt stand-in's kernel), run in the
arm64 builder image by `StagedMedia.BuildNetbootInitfs`. It installs the
kernel's modules, runs `mkinitfs` with Alpine's netboot features
(`base network squashfs usb virtio`, `diskimage.NetbootInitfsFeatures`) and
squashes the modules into the modloop (`modules/<release>/` at its root — the
layout Alpine's init mounts).

| Flag | Type | Meaning |
|---|---|---|
| `--modules` | string | the kernel's modules tarball (`lib/modules/<release>`) |
| `--release` | string | the kernel release |
| `--flavour` | string | names `initramfs-<flavour>` and `modloop-<flavour>` |
| `--output` | string | directory receiving both |

All four are required and none has a default.

```sh
platformctl-static diskimage netboot-initfs --modules /kernel/modules-virt.tar.gz \
  --release "$RELEASE" --flavour virt --output /out
```

## 5b. `platformctl diskimage diskless-root` (hidden)

The in-container step of a diskless media build, run in the builder image by
`StagedMedia.BuildDisklessRoot` with the staged media as its input and no
bind mount. It installs the media's platform onto a scratch image (no LUKS,
ext4 root, Secure Boot off so no DB key is generated), packs the installed
root partition with a reproducible `mksquashfs`, refuses a root without
`/sbin/init` or `/usr/bin/platformd` or with any private key material in it
(a `*.key` file, a PEM `PRIVATE KEY` block, a DER key). Before packing it
locks every account in `/etc/shadow` (and `shadow-`) that has a usable password
(`!` in the password field) and refuses any root where one remains: the
installer's root password must not reach the public image. It refuses a root
whose `/etc/trusted-platform/config.yaml` holds a plaintext value in any
`secret:"true"` field of the platform config, naming the fields; a secret
reference (`kms://`, `env://`, `file://`, …) passes. It then formats the
dm-verity tree with pinned parameters (sha256, 4096/4096, no
superblock, the given salt). It writes `rootfs.squashfs`, `rootfs.verity` and
`rootfs.roothash`; the host signs the manifest and drops `rootfs.roothash`.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--config` / `--platform-config` | string | | the install configuration, as for `assemble` (exactly one) |
| `--size` | int | `0` | scratch image size in MB; at least `2048`, so it must be given |
| `--work-dir` | string | | scratch image and mount point |
| `--output` | string | | directory receiving the three files |
| `--source-date-epoch` | int | `0` | every timestamp in the squashfs |
| `--salt` | string | | dm-verity salt, 64 hex characters |
| `--debug` | bool | `false` | rejected: debug mode (SSH root login, host keys) cannot be baked into the shared public root |

```sh
# what a diskless media build runs inside the builder container
platformctl-static diskimage diskless-root --platform-config /media/cdrom/configs/installer.yaml \
  --size 4096 --work-dir /work/scratch --output /work/out \
  --source-date-epoch 1766448000 --salt "$SALT"
```

## 6. Parity gap

`conventions/feature-docs.md` §4 requires a `CommandDefinition` per verb in
the integration parity suite. This repository defines no `CommandDefinition`
type; see [engineering.md §9](engineering.md#9-parity-gap).
