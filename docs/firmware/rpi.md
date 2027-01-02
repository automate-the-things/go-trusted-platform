# Raspberry Pi Boot Chain

> **Status: NORMATIVE** · Scope: what this repository builds for the Raspberry Pi boot chain; the SD-card image itself is [docs/factory-image/](../factory-image/) · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## What is built

| Piece | What it is | Where |
|---|---|---|
| Factory image | Alpine aarch64 on an SD card. The Pi firmware loads U-Boot as `kernel8.img`; U-Boot starts a signed UKI at `EFI/BOOT/BOOTAA64.EFI`. | `make image-rpi`, `pkg/diskimage/rpi`, [docs/factory-image/](../factory-image/) |
| TPM | Infineon SLB9670 on SPI0 CE1. U-Boot measures the boot into it. | `build/docker/uboot-builder/` |
| Signed HTTP boot | `boot.img` and `boot.sig`, signed by a fleet key in the KMS and served to the EEPROM. The 3 Model B+ has no EEPROM and is refused. | [Provision a fleet: signed HTTP boot](../factory-image/user.md#provision-a-fleet-signed-http-boot) |
| Probe | Checks `boot.sig`, the public key and its hash as the EEPROM does. | `platformctl bootstrap probe rpi-http` |
| Reference values | A signed CoRIM of the PCR values the image determines, written beside the image as `<image>.corim`. | [docs/factory-image/user.md](../factory-image/user.md#what-this-is) |

## What is not built

- The platform does not program the Pi's OTP. The steps an operator takes are in
  [docs/factory-image/user.md](../factory-image/user.md#provision-a-fleet-signed-http-boot).
- There is no `platformctl firmware` command and no Raspberry Pi package under
  `pkg/firmware`.
- The EEPROM's acceptance of a signed `boot.img` is not tested on hardware; the
  probe tests the signature, the key and the hash.

## Memory

A Raspberry Pi 3 Model B+ has 1 GB of RAM in total. The kernel, platformd and
QEMU take their share from it, so there is no compute-node template for that
board (`TestRaspberryPi3BPlus_NoComputeTemplate`,
`pkg/app/templates_raspberrypi_test.go`).
