# Upgrading a node

> **Status: NORMATIVE** · Scope: installing a new version of `platformd`, `platformctl` and `gatewayd` on one node · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

---

## How it works

There is no upgrade command. You stop the services, replace the binaries and
start the services again. Upgrade one node at a time and check it before you go
on.

What stops during the upgrade:

- `platformd`: the API, and every service it serves.
- `gatewayd`: its tunnels, overlay, VPN, NAT, load balancer addresses and BGP
  sessions. Traffic that needs one of them stops unless another gateway takes
  over.

---

## Prerequisites

- Root access to the node, and a console that does not depend on its network.
- The new binaries, for the right architecture.
- The unseal secret or enough Shamir shares, if the barrier is on.
- The recovery passphrase of the disk, if the disk is encrypted and you also
  change the kernel or the firmware.

---

## Upgrading

1. Note the present versions:

   ```bash
   platformd version
   platformctl version
   gatewayd version
   ```

2. Check that the node is healthy. Do not upgrade a node that has a problem:

   ```bash
   platformctl health --detailed
   ```

3. Make a backup ([backup-restore.md](backup-restore.md#making-a-backup)) and
   keep the old binaries:

   ```bash
   cp -p /usr/local/bin/platformd /usr/local/bin/platformd.old
   ```

   On an installed Alpine node the binaries are in `/usr/bin`. Do the same for
   `platformctl` and `gatewayd`.

4. Stop the services, replace the binaries and start the services.

   With the shipped systemd units:

   ```bash
   systemctl stop platformd
   install -m 0755 ./platformd ./platformctl /usr/local/bin/
   systemctl start platformd
   ```

   On an installed Alpine node:

   ```bash
   rc-service platformd stop
   install -m 0755 ./platformd ./platformctl /usr/bin/
   rc-service platformd start
   ```

   There `/usr/sbin/platformd` is a link to `/usr/bin/platformd`. Leave the link
   as it is. On a gateway do the same with `gatewayd`: it has the same link and
   the service name `gatewayd`. The platform ships no systemd unit for
   `gatewayd`; on another system, stop and start it the way you set it up.

5. If the barrier is on, unseal it
   ([../barrier/user.md](../barrier/user.md#unsealing-after-a-restart)). Until
   then the node does not serve its API.

6. Check the result:

   ```bash
   platformctl version
   platformctl status
   platformctl health --detailed
   ```

---

## Going back

1. Stop the services.
2. Put the old binaries back.
3. Restore the backup from step 3
   ([backup-restore.md](backup-restore.md#restoring)).
4. Start the services.

**Restore the data together with the old binaries.** The new version may have
written records that the old one cannot read. Changes made since the backup are
lost.

---

## Upgrading the kernel or the firmware

This is separate from the platform's own version. On a node installed with
Secure Boot, `apk upgrade linux-lts` also builds and signs the new boot image.
If that fails, the old image stays in place and the reason is in the system log
(`uki-rebuild failed`); without Secure Boot the boot image is not rebuilt.
The next boot stops and asks for the disk's recovery passphrase, because the
measurements changed. After that, `platformd` refuses to start until you go back
to the old kernel or authorize new TPM keys. Read
[After the measurements change](../installer/user.md#after-the-measurements-change)
before you reboot, and have the passphrase and console access ready. If the node
was installed with `recovery-key-strategy: destroy`, there is no passphrase: go
back to the old kernel or firmware, or reinstall the node.

- [Kernel upgrades](../installer/user.md#kernel-upgrades)
- [Firmware updates](../installer/user.md#firmware-updates)

A gateway that serves IPv6-only clients needs a NAT64 kernel module built for
the new kernel. Upgrade both together
([../gateway/user.md](../gateway/user.md#ipv6-only-clients-nat64)).

---

## Kubernetes

Upgrading a node does not upgrade the Kubernetes version of a cluster. The
platform has no operation for that
([kubernetes-upgrade](../kubernetes-upgrade/architecture.md)).

---

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| The service fails at once and does not come back | systemd stops trying after three failures in 60 seconds | Read `journalctl -u platformd`, correct the cause, then `systemctl reset-failed platformd` and start it |
| `text file busy` when you replace a binary | The service still runs | Stop it first |
| The node runs but the API does not answer | The barrier is sealed | Unseal it |
| `platformctl version` shows the old version | Another copy comes first in `PATH` | `command -v platformctl` |
| The node asks for a passphrase at boot | The measurements changed | See [Upgrading the kernel or the firmware](#upgrading-the-kernel-or-the-firmware) |

---

## Where to go next

- [monitoring.md](monitoring.md): watching the node after the upgrade
- [backup-restore.md](backup-restore.md): the backup and the way back
