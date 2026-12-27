# LUKS Key-Slot Management — User Guide

> **Status: NORMATIVE** · Scope: managing who and what can open a host's LUKS2 volume · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

---

## Before you start

- platformd must run as root for a verb that changes a keyslot; otherwise it
  refuses with a *root required* error. [cli.md](cli.md) §1 has the details.
- Run as root, on the host that holds the volume. The CLI checks root and
  auto-detects the device on the host it runs on.
- Pass `--device /dev/<device>` explicitly unless the volume is on one of the
  partitions listed in [cli.md](cli.md) §3.
- Passphrases are command-line arguments. Clear your shell history afterwards.

How the initramfs uses these keyslots at boot is in
[`docs/installer/engineering.md` §5](../installer/engineering.md).

---

## See what is on the volume

```
platformctl luks status     --device /dev/<device>
platformctl luks list-slots --device /dev/<device>
platformctl luks info       --device /dev/<device> -o json
```

`list-slots` reports each slot's type: `passphrase`, `fido2`, `tpm` or
`recovery`. A recovery key you add with `enroll-recovery` is listed as
`passphrase`, so note its slot number when you create it.

---

## Add a second passphrase

```
platformctl luks enroll-passphrase --device /dev/<device> \
    --existing-passphrase '<existing>' --new-passphrase '<new>'
```

The command prints the new slot number.

---

## Bind a FIDO2 security key

Register the authenticator first and note its credential ID, then:

```
platformctl luks enroll-fido2 --device /dev/<device> \
    --existing-passphrase '<existing>' --credential-id '<base64url-id>' --require-uv
```

`--require-pin` is refused and no keyslot is written: PIN entry is not
supported, and the slot would be guarded by a touch alone. Use `--require-uv`
for user verification.

---

## Bind the TPM

```
platformctl luks enroll-tpm --device /dev/<device> \
    --existing-passphrase '<existing>' --pcrs 7,9
```

The slot opens only while the chosen PCRs have the values they had at
enrollment. Without `--pcrs` the TPM opens the slot whatever was booted.
`--handle` selects the existing TPM key to seal under; leave it out to use
`0x81000001`.

Choose PCRs that change only when you want unlock to stop working; after a
firmware or boot-chain change that moves them, the TPM slot no longer opens the
volume and another slot must be used.

---

## Create a recovery key

```
platformctl luks enroll-recovery --device /dev/<device> \
    --existing-passphrase '<existing>' --key-file ./recovery.key
```

The key is written to `./recovery.key` **and also printed to the terminal**.
Name a file that does not exist yet: a new file gets mode `0600`, an existing
one keeps its own mode. Move the file offline and clear the terminal
scroll-back. The platform keeps no copy.

Note the slot number the command prints. If it fails with `failed to write
recovery key`, the slot exists but its key is lost: find the extra slot with
`list-slots`, remove it and run the command again.

---

## Rotate a passphrase

Find the slot with `list-slots`, then:

```
platformctl luks change-passphrase --device /dev/<device> --slot 0 \
    --old-passphrase '<old>' --new-passphrase '<new>'
```

On a host in FIPS mode this is refused for a slot whose key derivation is not
approved (Argon2). Add a new passphrase with `enroll-passphrase` and remove the
old slot.

---

## Retire a slot

```
platformctl luks test-unlock --device /dev/<device> --slot 3
platformctl luks remove-key  --device /dev/<device> --slot 3 --confirm
```

`remove-key` wipes the slot and cannot be undone. Make sure another slot you
can use still exists first; the last usable slot of a volume cannot be removed.
`test-unlock` confirms only that the slot exists; it does not prove a
credential opens it. Every transport, MCP included, gives that same answer.
