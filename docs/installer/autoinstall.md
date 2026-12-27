# Autoinstall Script Reference

> **Status: REFERENCE** · Last verified: 2026-12-27
> The embedded `autoinstall.sh`: config and hostname resolution, log upload and failure handling.

Reference for `autoinstall.sh` — the shell script that runs inside the
Alpine live environment during ISO-based installs. It resolves the
device config and hostname, runs `platformctl install system` (which
partitions the disk, installs the UKI and stores the LUKS keys for
first-boot sealing), uploads the install log, and powers off or reboots.

There is no `autoinstall.sh` in the source tree: `buildAutoinstallScript`
(`pkg/iso/customize.go`) generates it at build time, and
`createAutoinstallOverlay` puts it into the ISO's overlay. To change the
script, change that function.

For the bootstrap-level context in which autoinstall runs, see
`docs/architecture/bootstrap-flow.md` and
`docs/bootstrap/architecture.md` (Data flow — day zero through first boot).

---

## 1. Responsibilities

In order of execution:

1. Bring up the network, mount the install CD and install the Alpine packages
   the installer needs. On a network boot (`platform_bin_url`) the script
   downloads the CD's payload instead
2. Resolve device config (priority chain — §2)
3. Pick the target: `/dev/nbd0` on a `diskless-nbd` node
   (`nbd_install_target`; no local disk is scanned), otherwise the
   `disk.device` of the resolved config, and only when that is empty the
   first of `/dev/sda`, `/dev/sdb`, `/dev/sdc`, `/dev/nvme0n1` and `/dev/vda`
   that is not removable, is writable and holds at least 8 GB.
   `platformctl install configured-disk` reads the config, with the loader
   `install system` uses
4. Resolve hostname (priority chain — §3)
5. Run `platformctl install system`, which:
   - partitions the target disk (GPT, EFI + LUKS-wrapped root);
   - formats the filesystems (FAT32 EFI, ext4 root on LVM inside LUKS);
   - installs the UKI and tools;
   - adds the LUKS keys and stores them in `installer.luks` for
     first-boot sealing (§7);
   - creates a UEFI boot entry, keeping the fallback bootloader path
     if that fails.
6. Add the deployer's CA bundle to the installed system's trust store, when
   `http://<sink>/config/mac/<mac>/ca-bundle.pem` serves one
7. Upload install.log to the deployer (§5)
8. Run the `after-install` action — `poweroff` by default, or `reboot`

---

## 2. Config Resolution Priority Chain

The first source that yields a config wins:

| Priority | Source | Tried when |
|---|---|---|
| 1 | `<URL>/<mac>/installer.yaml`, then `<URL>?mac=<mac>` | `platform_config=<URL>` is on the kernel command line |
| 1b | `http://<sink>/config/mac/<mac>/installer.yaml` | Priority 1 gave nothing and `platform_debug_sink=<sink>` is on the kernel command line |
| 2 | `/media/cdrom/configs/installer.yaml`, baked into the ISO | Nothing was fetched |
| 3 | The installer's built-in defaults | No config at all. For tests only |

Priorities 1 and 1b try the MAC of every `eth*` and `en*` interface in turn.
In a path the MAC is lowercase with dashes; in the `?mac=` query it has colons.
A fetched body is accepted when it is not empty and its first line does not
start with `<`, as an HTML error page does. Beside a config found by path, the
script also fetches `ca-bundle.pem` from the same directory; its absence is not
an error.

Implementation: `buildAutoinstallScript` in `pkg/iso/customize.go`.

**The installed system's runtime config.** The installer copies
`/media/cdrom/configs/installer.yaml` onto the target as
`/etc/trusted-platform/config.yaml`. On a CD rebuilt from a netboot media
set's payload (`.payload-complete`) that file is the set's *baked* config, so
`stage_node_config` (`iso.NodeConfigFunction`) replaces it with the config
the install actually runs with — the node's own, fetched per MAC — and the
set's `ca-bundle.pem` with the fetched CA bundle, before the installer runs.
A failed copy ends the install: a node must never come up with the generic
config. A real CD (virtual media) is read-only and left alone.

---

## 3. Hostname Resolution Priority Chain

Hostname resolution is **independent of config resolution**. Even
when PRIO 2 (baked) wins the config race, PRIO -1 can override the
hostname:

```
                autoinstall needs hostname
                          │
                          ▼
  ┌──────────────────────────────────────────┐
  │ PRIO -1 — Orchestrator per-MAC publish   │
  │   For each local NIC MAC:                │
  │     GET http://<sink>/config/mac/<mac>/  │
  │         hostname                         │
  │   First usable answer wins               │
  └──────────┬───────────────────────────────┘
             │ none
             ▼
  ┌──────────────────────────────────────────┐
  │ PRIO 0 — Kernel cmdline                  │
  │   /proc/cmdline: platform_hostname=X     │
  └──────────┬───────────────────────────────┘
             │ absent
             ▼
  ┌──────────────────────────────────────────┐
  │ PRIO 1 — Config yaml                     │
  │   os.hostname of the first file present  │
  │     (list below)                         │
  └──────────┬───────────────────────────────┘
             │ empty
             ▼
  ┌──────────────────────────────────────────┐
  │ PRIO 2 — Alpine live env hostname        │
  │   `hostname` command fallback            │
  └──────────────────────────────────────────┘
```

An answer is usable when it is not empty and does not start with `<`, as an HTML
error page does. `<sink>` is `platform_debug_sink` from the command line, else
port 8080 on the DHCP server, else on the default gateway.

PRIO 1 reads the first of these that exists: `/etc/platformd/install.yaml`,
`/etc/platformd/config.yaml`, `/media/cdrom/configs/installer.yaml`,
`/mnt/cdrom/configs/installer.yaml`. On a network boot
the third file is the config fetched in §2, because `stage_node_config` put it
there; on a real CD it is the baked config, and the fetched one is not read.
The name is lowercased, and a character other than a letter, a digit, a dot or a
hyphen becomes a hyphen. If the chain ends in nothing, or in a live-environment
name such as `localhost` or `alpine`, the node is named `trusted-platform`.

Implementation: `resolve_platform_hostname()`, embedded shell in
`pkg/iso/customize.go`.

---

## 4. Kernel Command-Line Parameters Consumed

Full reference at `docs/reference/kernel-cmdline.md`. Parameters read
by `autoinstall.sh`:

| Parameter | Purpose |
|-----------|---------|
| `platform_config=<URL>` | Dynamic config-server base URL |
| `platform_hostname=<name>` | Hostname override (PRIO 0 of hostname chain) |
| `platform_debug_sink=<host:port>` | Deployer HTTP sink for install-log + /config/mac fetches |
| `platform_apk_mirror=<url>` | Package mirror, passed to the installer as `--mirror` |
| `platform_bin_url=<url>` | Media set of a network boot: the script downloads `payload.list` and every file it names, and checks each SHA-256 digest |
| `platform_debug=1` | Selects the debug install settings |

`pkg/iso` also bakes `bootstrap_strategy`, `bootstrap_dns`,
`bootstrap_noise_key` and `bootstrap_spki_pin` from the build config when
they are set. The script does not read them, and nothing in this
repository parses them from `/proc/cmdline`.

---

## 5. Install-Log Upload

After install (success or failure), autoinstall appends a postmortem
manifest to `/tmp/install.log` and `PUT`s it to:

```
PUT http://<platform_debug_sink>/installs/mac/<mac>/install.log
PUT http://<platform_debug_sink>/installs/<hostname>/install.log
```

Both are sent. The MAC path (lowercase, dashed) is what the orchestrator polls;
without a MAC the first upload uses the hostname path too. Progress checkpoints go to
`/installs/<hostname>/checkpoint-<name>.txt`. The receiving end is the
iPXE HTTP server ([`docs/ipxe/api.md`](../ipxe/api.md)).

If `platform_debug_sink` is not set on the cmdline, autoinstall
auto-detects the DHCP server from the leases file, else takes the default
gateway, and uses port 8080 on it. This matches the deployer's pxeboot HTTP
server port in the standard bootstrap topology.

---

## 6. Disk Partitioning Layout

Produced layout on target disk:

```
  /dev/sda (GPT)
  ├── /dev/sda1  538 MiB (default)  FAT32  EFI system partition (ESP)
  │     ├── EFI/BOOT/BOOTX64.EFI (the UKI)
  │     └── tpm2/installer.luks (keys for first-boot sealing)
  └── /dev/sda2  remainder LUKS2 container
        └── cryptroot (mapper)
              └── LVM vg0/root
                    └── ext4 root filesystem
                          ├── /etc/trusted-platform/config.yaml (resolved config)
                          └── /var/lib/trusted-platform/
```

The installed system mounts the ESP at `/boot/efi`. LVM is the
`disk.root-filesystem: lvm` default; the volume names come from
`disk.lvm-volume-group` and `disk.lvm-logical-volume`.

The ESP size comes from `disk.efi-partition-size` (default 538 MiB). LUKS2
keyslot 0 holds the install passphrase. Keyslot 1 holds a random 32-byte
key that first boot seals to the TPM. Keyslot 2 holds the recovery key,
which is handled per `recovery-key-strategy` ([factory-reset.md](factory-reset.md)).
First boot kills keyslot 0.

### Drive and install settings

These keys go in the device config (§2), the file `platformctl install system`
reads with `--config`. Where a key also has a flag, a
flag that is set explicitly wins.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `disk.efi-partition-size` | integer, MiB | `538` | Size of the ESP. The root partition starts after it |
| `disk.lvm-logical-volume` | string | `root` | Name of the root logical volume. Used only with `disk.root-filesystem: lvm` |
| `disk.encryption.mapped-name` | string | `cryptroot` | Device-mapper name under which the installer opens the LUKS2 container. A bad name is refused before the disk is changed |
| `os.filesystem-type` | `lvm` or `ext4` | `disk.root-filesystem` | Decides which packages are installed: `lvm` adds the LVM tools. It does not change the disk layout |
| `os.lockdown-mode` | `integrity` or `confidentiality` | `confidentiality` | Sets `lockdown=` on the kernel command line. Used only with `os.lockdown: true`. Any other value logs a warning and gives `confidentiality` |
| `os.platformd-binary` | string, a path | none | The `platformd` file copied to `/usr/bin/platformd`. Without it the installer takes `platformd-bin/platformd` from the first of `/media/cdrom`, `/media/usb` and `/mnt/cdrom` that has it. An ISO built with a `platformd` binary passes `--platformd-binary`, which wins over this key |
| `os.webui-install-path` | string, a path | `/var/lib/trusted-platform/public_html` | Directory on the installed system for the web UI. It has no effect when the install media carries no web UI |
| `seal-pcrs` | list of integers | none; required | TPM PCRs the LUKS key is sealed to, for example `[7, 11]`. The installer writes the list to `pcr-banks` on the ESP. At first boot `disk.encryption.tpm.seal-pcrs` wins when it is set |

A fetched config without `seal-pcrs` is not installed on the target: the
installer takes the config baked into the media instead. The install fails when
that one has no `seal-pcrs` either.

`platformctl iso profile generate` writes these settings with underscores, for
example `efi_size`. `install system` does not read that spelling.

---

## 7. TPM Sealing at First Boot

- `autoinstall.sh` does not seal. `platformctl install system`
  (`prepareLUKSKeyForTPM` in `pkg/installer`) adds the keyslot 1 and 2
  keys, then stores them in the encrypted `installer.luks` container on
  the ESP. No plaintext key is written.
- First boot seals the keyslot 1 key to the TPM PCR policy
  (`FirstbootSealStrategy` in `pkg/firstboot/strategy.go`, files
  `seal-platform.pub` / `seal-platform.priv`; PCRs in `docs/tpm/engineering.md`).
- Unseal at runtime lives in `platform-initrd` — see
  `docs/installer/architecture.md` §5 (Phase B — first production boot).

---

## 8. Failure Paths

| Stage | Failure | Autoinstall behavior |
|-------|---------|----------------------|
| Packages | A package the installer needs cannot be installed | `error`: stops before the installer runs |
| Payload | On a network boot, a payload file is missing or does not match its digest | `error`: stops before the installer runs |
| Config resolve | No source has a config | Logs "No installer configuration found, using defaults" and installs with the built-in defaults |
| Target | The resolved config cannot be read or is not a valid configuration | `error`: stops before the installer runs; no disk is scanned |
| Target | The configured `disk.device` is not a block device | `error`: stops before the installer runs; no other disk is chosen |
| Target | `disk.device` is empty and no local disk qualifies (not a `diskless-nbd` node) | `error`: stops before the installer runs |
| Target | `diskless-nbd` node that did not enrol | The installer refuses with `ErrorTypeEnrollment` before the TPM or the export is touched; uploads log; **stops in the installer** ([engineering](engineering.md#enrolling-before-the-attach)) |
| Target | `diskless-nbd` node whose `/dev/nbd0` is not attached to its export | The installer refuses with `ErrorTypeNBDTarget` before the TPM or the export is touched; uploads log; **stops in the installer** ([engineering](engineering.md#attaching-before-the-install)) |
| Partition | Target disk missing or too small | Aborts; uploads log with the exit code; **stops in the installer** |
| LUKS format | Entropy starvation, keyslot init fail | Aborts; uploads log; **stops in the installer** |
| LUKS keys | Keyslot add, missing platform config or `installer.luks` creation fails | Aborts; uploads log; **stops in the installer**. TPM sealing is a first-boot step (§7), not an install failure |
| UEFI boot entry | `efibootmgr --create` fails | Logs a warning and continues; firmware finds the UKI at the fallback path `EFI/BOOT/BOOTX64.EFI` |
| Completion | UKI absent or empty on the ESP, a device refuses `blockdev --flushbufs`, or a mount survives even a lazy unmount | Aborts; uploads log; **stops in the installer** |
| Upload | No sink resolved, or the sink is unreachable | Install continues; the log is not uploaded and is not saved to the target disk. Checkpoints behave the same way |
| Console | The console the wrapper hands `autoinstall.sh` refuses writes | Install continues; the script's output goes to `/dev/null` and every `log` line still reaches `/tmp/autoinstall-debug.log` and the kernel log |
| Exit trap | A command in the exit trap fails | Ignored; the script exits with the status it had before the trap ran |

### A failed install does not reboot

The `after-install` action (`reboot` or `poweroff`) applies to the **success**
branch only. On a non-zero installer exit the wrapper dumps `/tmp/install.log`
to the console, uploads the `install-failed` checkpoint and the log with its
exit code, then exits 1 — leaving the machine in the installer where the
failure can be read.

That matters most for the completion row above. Rebooting a host whose EFI
system partition has no bootloader on it produces an unbootable machine whose
install reported success, with the real cause a warning in a log nobody reads.

The chain is: `pkg/installer` returns an error → `platformctl install system`
returns `ErrInstallationFailed` → `cmd/platformctl` exits 1 → the wrapper's
`INSTALL_RESULT` is non-zero → the failure branch runs. Every link is required;
`TestAutoinstallScript_FailedInstallDoesNotReboot` in `pkg/iso` pins the last
two, because a test inside `pkg/installer` alone cannot see this seam.

---

## 9. Debugging

`pkg/iso` bakes `platform_debug=1` onto every ISO's kernel command line
([engineering.md §10](engineering.md#10-behaviour-to-know)).

The install trace is `/tmp/install.log`. On failure the wrapper dumps it
to the console. It is uploaded per §5 whenever a sink resolves. The ISO's
default command line has a console on both `ttyS0` and `ttyS1`, so the
output is visible over BMC serial-over-LAN on either port. Supermicro X10
boards use `ttyS0`.

---

## 10. See Also

- `docs/architecture/bootstrap-flow.md` — overall bootstrap architecture
- `docs/bootstrap/architecture.md` (Data flow — day zero through first boot) — orchestrator side of config delivery
- `docs/installer/architecture.md` §5 (Phase B) — post-reboot boot path
- `docs/installer/iso-building.md` — how the ISO was built
- `docs/reference/kernel-cmdline.md` — all recognized cmdline params
- `docs/tpm/engineering.md` — PCR policy used by LUKS seal
