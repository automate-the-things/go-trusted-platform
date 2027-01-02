# Backing up and restoring a node

> **Status: NORMATIVE** · Scope: the state of `platformd` and `gatewayd` on one node · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

---

## How it works

There is no backup command. A backup is a copy of the node's directories, taken
while the services are stopped or from a file system snapshot.

**Copy all directories at the same moment.** Certificates, keys and records are
in different directories and refer to each other. One directory alone, or two
of different ages, cannot restore a node.

---

## What to copy

| What | Where | Holds |
|---|---|---|
| Platform directory | `platform-dir`; default `trusted-data` in the directory `platformd` starts in | CA keys kept in software, platform keys, attestation data, SDN policies, registry, configuration snapshots |
| Data directory | `quicbaas.data-dir`; default `trusted-data/quicbaas` | All records, CA certificates and revocation lists, stored objects, the write-ahead log |
| Write-ahead log | `quicbaas.wal-dir`, only if it is outside the data directory | The newest changes |
| Configuration | `/etc/trusted-platform`, or the directory you pass with `--config-dir` or `--config` | The configuration files |
| Gateway, if the node runs `gatewayd` | `/etc/gatewayd` and `/var/lib/gatewayd` | The gateway's configuration and state |

With the shipped systemd units and sample configurations, and on a node made by
the installer, the first three are normally all under
`/var/lib/trusted-platform`. Check your own values:

```bash
grep -rnE 'platform-dir|data-dir|wal-dir' /etc/trusted-platform
```

**These copies do not include:**

- Keys in a TPM, an HSM or a cloud key service. Use the backup tools of that
  product.
- The records of a separate data plane server. If `quicbaas.transport` is not
  `embedded`, back up that server's data directory too.
- The unseal secret or the Shamir shares, and the recovery passphrase of an
  encrypted disk. Keep them apart from the backup.

---

## Making a backup

1. Stop the services:

   ```bash
   systemctl stop platformd
   ```

   On an installed Alpine node: `rc-service platformd stop`. If the node runs
   `gatewayd`, stop it too. That ends its tunnels and BGP sessions.

2. Copy the directories, with owners and permissions:

   ```bash
   umask 077
   tar --numeric-owner -cpf node-backup.tar \
     /etc/trusted-platform /var/lib/trusted-platform
   ```

   Add `/etc/gatewayd` and `/var/lib/gatewayd` on a gateway, and every directory
   from the table that is somewhere else.

3. Note the version. You need the same one to restore:

   ```bash
   platformd version > node-backup.version
   ```

4. Start the services again. If the barrier is on, unseal it
   ([../barrier/user.md](../barrier/user.md#unsealing-after-a-restart)).

5. **Encrypt the archive and move it off the node.** It contains private keys.
   Anyone who can read it can issue certificates in your name.

To keep the services running, take an atomic snapshot that covers every
directory (for example LVM, ZFS or Btrfs) and copy from the snapshot. Copying
the live directories does not give a usable backup.

---

## Restoring

1. Install the same version of the binaries that made the backup.
2. Stop the services.
3. Move the present directories away. Do not unpack over them.
4. Unpack to the same paths:

   ```bash
   tar --numeric-owner -xpf node-backup.tar -C /
   ```

5. Start `platformd` and unseal the barrier with the secret or the shares that
   were valid when the backup was made.
6. Check the result:

   ```bash
   platformctl status
   platformctl health --detailed
   platformctl db list
   ```

7. Start `gatewayd`, if the node runs it.

Everything that changed after the backup is lost. Certificates revoked since
then are valid again in the restored records: revoke them again.

### On another machine

Keys that a TPM protects do not move. A node whose barrier, disk or platform
keys are sealed to a TPM can only be restored on the machine that made the
backup. On a new machine, install and enroll a new node instead
([../installer/user.md](../installer/user.md)).

If only the measurements of the same machine changed, see
[After the measurements change](../installer/user.md#after-the-measurements-change).

---

## What is not a backup

**`platformctl db dump`** writes records to files for reading or for a report.
There is no command that reads them back, and types that cannot be listed are
left out without a message. See
[../daemon/cli.md](../daemon/cli.md#52-db-dump).

**Configuration snapshots** protect against a bad configuration change. They
are kept on the same node and hold no records. See
[../daemon/user.md](../daemon/user.md#changing-configuration-without-locking-yourself-out).

---

## Test your backup

Restore to a test machine at regular intervals, and check that the node starts
and lists its records. Use a node without TPM-sealed keys for this, and keep it
off the production network: it has the same identity as the original.

---

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| The node starts empty | The service uses other directories than the ones you restored | Compare `platform-dir` and `quicbaas.data-dir` with the restored paths |
| The node waits in state `sealed` | The barrier is on | Unseal it |
| The unseal secret is refused | The secret was changed after the backup | Use the one that was valid at the time of the backup |
| The CA has certificates but cannot sign | The platform directory is missing or older than the data directory | Restore both from the same backup |
| Permission errors at start | The owners were not kept | Unpack as root with `--numeric-owner -p` |

---

## Where to go next

- [../ca/configuration.md](../ca/configuration.md#backing-up-ca-state): where each part of the CA is kept
- [upgrade.md](upgrade.md): a backup is the first step of an upgrade
