# U-Boot builder

Builds the two U-Boot binaries the Raspberry Pi factory image needs from one
pinned upstream release, inside an Alpine container:

| Board | Loaded by | TPM transport | Used for |
|---|---|---|---|
| `rpi_arm64` | the Raspberry Pi firmware, as `kernel8.img` | Infineon SLB9670 on SPI0 CE1, bit-banged over GPIO (`SOFT_SPI` + `TPM2_TIS_SPI`) | the SD-card image |
| `qemu_arm64` | `qemu-system-aarch64 -M virt -bios u-boot.bin` | `tpm-tis-device` (swtpm), memory-mapped (`TPM2_MMIO`) | the emulated end-to-end tests |

Both carry the same EFI configuration: `EFI_TCG2_PROTOCOL` measured boot,
`EFI_SECURE_BOOT` with the platform's PK/KEK/db **preseeded into the binary**
(`EFI_VARIABLES_PRESEED`), a FAT-backed variable store on the ESP
(`EFI_VARIABLE_FILE_STORE`, `ubootefi.var`), and the standard boot flow that
finds `EFI/BOOT/BOOTAA64.EFI` on the first FAT partition.

```
make build KEYS_DIR=~/.trusted-platform/secure-boot   # PK.crt KEK.crt DB.crt
make verify                                           # check the output against SHA256SUMS
```

or, from the repository root, `make uboot-build`. Output:

```
output/rpi_arm64/{u-boot.bin,u-boot.config,overlays/tpm-soft-spi.dtbo,SHA256SUMS}
output/qemu_arm64/{u-boot.bin,u-boot.config,SHA256SUMS}
output/manifest.json    # version, tarball sha256, cache key, owner GUID, measured PCRs
```

`pkg/diskimage/uboot` is the Go consumer: it computes the same cache key from
the same inputs (`make cache-key`), skips the build when `manifest.json`
already carries it, and verifies `SHA256SUMS` before anything is staged.

Source: the release tarball (`UBOOT_SHA256`) first; if it cannot be downloaded, the GitHub tag archive `v$(UBOOT_VERSION).tar.gz`, pinned by `UBOOT_FALLBACK_SHA256` and verified fail-closed the same way. The verified archive is kept in the Docker volume `trusted-platform-uboot-src` and reused. `build-uboot.sh` applies every `patches/*.patch` to the unpacked source.

## Network boot

Both boards also carry U-Boot's standard network boot
(`configs/common-efi.config`): after the disks, `bootflow scan` tries
`BOOTDEV_ETH` — DHCP, then TFTP of the offered bootfile, run as an EFI
application under the same Secure Boot verification as a disk-booted UKI
(`BOOTMETH_EFILOADER`). The DHCP request identifies the client as a standard
EFI AArch64 PXE client (`DHCP_PXE_CLIENTARCH=0xb`, RFC 4578 option 93), so
the platform's PXE server — or any other with a per-architecture bootfile
map — hands it the signed arm64 iPXE rather than an x86 binary. The vendor
class stays U-Boot's own `U-Boot.armv8` (a non-visible Kconfig symbol), which
the platform's DHCP server recognises. This needs the legacy network stack
(`NET_LEGACY`): lwIP's DHCP client sends neither option 60 nor option 93.

`build-uboot.sh` fails the build if a fragment option was dropped by
Kconfig, and if a `# CONFIG_X is not set` line (here `NET_LWIP`) came back
enabled.

## One start of a staged image

The boot command starts `EFI/Linux/trusted-platform-next.efi` once, when
`EFI/TRUSTED_PLATFORM/bootcount` on the same partition asks for it. At any
other start it runs `altbootcmd`, which is the standard boot flow. The file is
the one of U-Boot's boot counter (`drivers/bootcount/bootcount_fs.c`), four
bytes:

| Byte | Meaning |
|---|---|
| 0 | the magic, `0xbd` |
| 1 | the version, 1 |
| 2 | the count of starts |
| 3 | `upgrade_available`: 0 nothing armed, 2 armed |

While `upgrade_available` is not 0, U-Boot adds one to the count and writes the
file before it runs any boot command. The boot command compares the whole file
with `bd 01 01 02`, armed and counted once:

- **The first start after arming** starts the staged image. If the image is
  missing, is refused by Secure Boot, or returns, U-Boot resets.
- **The next start** has a count of 2, which is over the limit of 1, and U-Boot
  runs `altbootcmd` in place of the boot command.
- **A missing or damaged file** makes U-Boot write a new one with
  `upgrade_available` 1. That value is not 2, so it starts nothing. This is why
  armed is 2.
- **A count that could not be written** stays 0 on the disk, and the default
  image starts.

`bootefi` checks the staged image against the same db as the default one.

U-Boot looks at the first partition of one device: the SD card (`mmc 0`) on the
Pi, the virtio disk on the QEMU board. A Pi that starts from USB or NVMe always
starts its default image. The names and the boot command are in
`configs/common-efi.config`. The device, the address the file is read to and
`altbootcmd` differ between the boards and are in `configs/<board>-tpm.config`.
`pkg/bootonce` writes the file.

## Why the keys are compiled in

With `EFI_SECURE_BOOT` on, U-Boot deliberately does not restore
time-authenticated variables (PK, KEK, db, dbx) from `ubootefi.var` on the
ESP: a file on an unauthenticated FAT partition cannot be the root of trust
for its own verification. The preseed image is the one place U-Boot accepts
them from, so a Secure Boot key set implies a U-Boot build, and the build is
cached by the certificates' digests. `SecureBoot=1` is derived from the
presence of PK at boot.

## Why the TPM is bit-banged

Mainline U-Boot has no driver for the BCM2835 SPI controller. Its `SOFT_SPI`
driver bit-bangs the bus over GPIO, and `configs/tpm-soft-spi.dts` describes
SPI0's pins (SCLK 11, MOSI 10, MISO 9, CE1 7, reset 24) as a `spi-gpio` bus
with the SLB9670 as its only device. Linux binds the same node with
`spi-gpio` + `tpm_tis_spi`, so one overlay serves both stages; the kernel's
own `tpm-slb9670` overlay (hardware SPI0) is **not** applied. The overlay is
compiled here with `dtc` and shipped in `output/rpi_arm64/overlays/`.

## What is measured

U-Boot's `EFI_TCG2_PROTOCOL` extends PCR 0 (`EV_S_CRTM_VERSION`, the U-Boot
version string — the Raspberry Pi VC firmware measures nothing), PCR 1 (boot
variables, hand-off tables), PCR 2 (drivers), PCR 4 (the loaded EFI
application, i.e. the UKI), PCR 5 (ExitBootServices), and PCR 7 (the Secure
Boot variables and the db entry that verified the image); the Linux EFI stub
extends PCR 9 with the initrd through the same protocol. `manifest.json`
records `measured_pcrs`. DTB measurement (`EFI_TCG2_PROTOCOL_MEASURE_DTB`) is
left off because U-Boot rewrites `/chosen/kaslr-seed` on every boot.

## Limits, stated

- The root of trust is the U-Boot binary on an unauthenticated FAT
  partition; Raspberry Pi OTP signed boot is out of scope for this builder.
- `ubootefi.var` on the ESP still carries the non-authenticated variables
  (boot order and the like) and can be edited by anyone with the card. So can
  the boot count file: it chooses between two images that db accepts.
- `rpi_arm64_defconfig` covers Pi 3B+/4B/CM4/400; Pi 5 support in mainline is
  recent and unvalidated here.
