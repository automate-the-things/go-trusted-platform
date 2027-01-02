# Hardware Validation Runbook

> **Status: REFERENCE** · Scope: the checks that need real hardware, on a Raspberry Pi, an x86 server and an AVR board · Last verified: 2026-12-24
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md) · [hardware-validation.md](hardware-validation.md).

CI runs the platform under emulation: QEMU, OVMF, swtpm and a virtual BMC. This
page lists the steps that only real hardware can confirm, in the order to run
them. Each step links the page that holds its commands. No CI job runs any of
them.

## Raspberry Pi 4

The board, the TPM and the console wiring are in
[Raspberry Pi on hardware](../ipxe/user.md#raspberry-pi-on-hardware). Run the
steps in order: each one proves what the next one stands on.

| # | Step | It passes when |
|---|---|---|
| 1 | [Boot the SD image](../ipxe/user.md#step-1-the-sd-image) | The five first-boot milestones appear, and [Verify on the node](user.md#verify-on-the-node) holds |
| 2 | [Netboot onto the SD card](../ipxe/user.md#step-2-netboot-onto-the-sd-card-boot_model-sd) | The installer writes the card and posts its log, and the node boots from the card |
| 3 | [Prove signed HTTP boot](../ipxe/user.md#step-3-prove-signed-http-boot-before-any-otp-burn) | `platformctl bootstrap probe rpi-http` is green, and the board fetches `boot.img` and `boot.sig` and shows the U-Boot banner |
| 4 | [Boot diskless](../ipxe/user.md#step-4-diskless-boot_model-diskless) | The first boot provisions the TPM, and the next boot finds the identity and skips provisioning |
| 5 | [Burn the OTP hash](user.md#6-burn-the-otp-hash--irreversible) | The board still boots the signed `boot.img` |

Step 5 is **irreversible**. It needs step 3 green and the owner's decision, and
it is never done on a Pi 5 or CM5.

What the EEPROM accepts is not proven by the probe. Check each point of
[What hardware must still confirm](user.md#what-hardware-must-still-confirm)
during steps 3 and 5.

## x86 server

Run these once for each server model that goes to production.

| # | Step | It passes when |
|---|---|---|
| 1 | [Enroll the Secure Boot keys](../firmware/secure-boot.md#operator-workflow-on-real-hardware-x10) | `platformctl secure-boot status` shows PK, KEK and db, and the firmware has left Setup Mode |
| 2 | [Run the hardware tier](../firmware/secure-boot.md#hardware-integration-tier) on the node: `make integration-test-secureboot-hw` | The target passes. It needs a provisioned TPM and never writes an EFI variable |
| 3 | [Test the rollback](../firmware/secure-boot.md#hardware-validation) | With PK deleted and `enforce: false`, the installer runs again |
| 4 | [Validate the BMC certificate path](../bmc/user.md) of a Supermicro board that has only the vendor CGI endpoint | The certificate installs with `backend: smc-cgi`; until then leave `allowcgifallback` off |

## AVR board

The [physical-board enrollment run](../firmware/avr-attestation.md#physical-board-enrollment-run)
takes a board through ACME `device-attest-01`. It cannot run yet: its
[status](../firmware/avr-attestation.md#status) lists the missing pieces.

## Record the result

Note the board or server model, the firmware or bootloader release, the image
version and the outcome of each step on the issue the run belongs to. A step
that fails is a defect: the page it links must not describe it as working.
