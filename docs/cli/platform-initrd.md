# platform-initrd Reference

> **Status: REFERENCE** · Last verified: 2026-12-23
> The `platform-initrd` early-boot binary's commands and flags. The code is
> `cmd/platform-initrd/` and `pkg/boot/commands/`.

`platform-initrd` is the boot binary of the initramfs. It unlocks the LUKS root
with TPM-sealed keys or a fallback method, or mounts the root of a diskless
node.

It is not user-facing: dracut hooks call it during boot. Everything after
`switch_root` is `platformctl` and `platformd`.

`make platform-initrd` builds it as a static, stripped binary.
`make platform-initrd-debug` keeps the symbols, and `make platform-initrd-arm64`
cross-compiles it for arm64.

## Synopsis

```
platform-initrd boot       Unlock the encrypted root filesystem
platform-initrd recovery   Recovery mode
platform-initrd version    Print the version, git commit and build date
```

The binary exits 0 on success and 1 on any error.

## boot

| Flag | Short | Type | Default | Meaning |
|------|-------|------|---------|---------|
| `--device` | `-d` | string | _(empty)_ | LUKS device path. Required unless `--diskless` is set or the kernel command line selects `platform_boot_model=diskless-nbd`. |
| `--name` | `-n` | string | `cryptroot` | Only logged. The mapping is always `cryptroot`. |
| `--diskless` | | bool | `false` | Mount the dm-verity root the signed kernel command line describes. Needs `platform_boot_model=diskless` there, and excludes `--device`. |
| `--root-mount` | | string | `/sysroot` | Root mount point for `--diskless`. |
| `--diskless-work-dir` | | string | `/run/platform/diskless-root` | Tmpfs work directory for `--diskless`. |
| `--timeout` | | int | `30` | Unlock timeout in seconds. |
| `--pcrs` | | uint list | _(unset)_ | PCRs of the TPM policy. When unset, read from `<efi-path>/tpm2/pcr-banks`, then from the platform `config.yaml`. |
| `--fallback` | | bool | `true` | Register the unlock methods TPM-PCR, TPM-Upgrade, FIDO2 and password. With `--fallback=false` only the first-boot key file remains. |
| `--emergency` | | bool | `false` | Start an emergency shell when the boot fails. |
| `--tpm-path` | | string | `/dev/tpmrm0` | TPM device path. |
| `--efi-path` | | string | `/boot/efi` | EFI partition mount point. |
| `--xkms-dir` | | string | `/etc/trusted-platform/xkms` | XKMS storage directory. |
| `--fips` | | bool | `false` | Recorded but not read. The kernel's FIPS mode selects the keyslot KDF ([FIPS mode](../fips/cli.md)). |
| `--verbose` | `-v` | bool | `false` | Verbose logging. |
| `--debug` | | bool | `false` | Debug logging. Implies `--verbose`. |

```bash
platform-initrd boot --device /dev/sda2
platform-initrd boot --device /dev/sda2 --timeout 60 --pcrs 0,7,9
platform-initrd boot --diskless --root-mount /sysroot
```

With `platform_boot_model=diskless-nbd` and no `--device`, `boot` first attaches
the root over the overlay network. The enrollment client that needs is not
wired, so today this attach fails.

## recovery

| Flag | Short | Type | Default | Meaning |
|------|-------|------|---------|---------|
| `--device` | `-d` | string | _(required)_ | LUKS device path. |
| `--name` | `-n` | string | `cryptroot` | Only logged. The mapping is always `cryptroot`. |
| `--interactive` | | bool | `false` | Show the recovery menu instead of running the unlock sequence. |
| `--fido2` | | bool | `true` | Recorded but not read. |
| `--reseal-pcrs` | | bool | `true` | Recorded but not read. Recovery does not reseal the TPM-PCR key. |
| `--tpm-path` | | string | `/dev/tpmrm0` | TPM device path. |
| `--efi-path` | | string | `/boot/efi` | EFI partition mount point. |
| `--xkms-dir` | | string | `/etc/trusted-platform/xkms` | XKMS storage directory. |
| `--fips` | | bool | `false` | Recorded but not read. The kernel's FIPS mode selects the keyslot KDF ([FIPS mode](../fips/cli.md)). |
| `--verbose` | `-v` | bool | `false` | Verbose logging. |
| `--debug` | | bool | `false` | Debug logging. Implies `--verbose`. |

```bash
platform-initrd recovery --device /dev/sda2
platform-initrd recovery --device /dev/sda2 --interactive
```

`recovery` registers only the first-boot key file
(`/mnt/installer/luks-key.bin`) as an unlock method. It does not register the
password, FIDO2 or TPM methods, so the password entry of the menu answers
`password strategy not available`. To unlock with a passphrase, use `boot`,
which tries the password after the other methods. The menu also shows TPM
diagnostics and PCR values, starts a shell and reboots. Its reseal entry always
refuses.

The log is `/var/log/platformd/recovery.log`.

## version

Prints the version, the git commit and the build date. No flags.

```bash
platform-initrd version
```

## Boot flow

```
platform-initrd boot       unlocks the root (first boot: with the installer's key file)
        │
switch_root
        │
tpm-firstboot-seal         OpenRC service; runs `platformctl firstboot` unless the
        │                  LUKS key is already sealed to the TPM
platformd                  normal operation
```

[Installer architecture](../installer/architecture.md) describes the first boot
in full.

## See also

- [daemon/cli.md](../daemon/cli.md): `platformctl` root verbs and the `platformd` daemon
- [bootstrap/cli.md](../bootstrap/cli.md) §10: `platformctl firstboot`
- [installer/engineering.md](../installer/engineering.md): unlock strategies
