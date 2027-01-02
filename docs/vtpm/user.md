# Virtual TPM — Using It

> **Status: REFERENCE** · Last verified: 2027-01-01
> Working with virtual TPMs, in the order you do it. Internals are in
> [engineering.md](engineering.md).

---

## What this is

A virtual TPM gives a VM its **own** root of trust rather than borrowing the
host's. That is what makes per-VM attestation mean anything: a quote from a VM's
vTPM says something about that VM, not about the machine it happens to be on.

Underneath it is swtpm — a software TPM daemon — with the platform managing the
bundles, their identities and their lifecycle.

`compute create` makes a bundle for each VM on its own. Use the commands below
for bundles you manage yourself.

---

## Two nouns to keep straight

| Noun | What it is | Verbs |
|---|---|---|
| **Template** | A specification — Secure Boot on/off, EK algorithm | `vtpm template create\|list\|delete` |
| **Bundle** | An instantiated vTPM: state, NVRAM, socket | `vtpm create\|clone\|list\|info\|delete\|export\|import`, plus runtime verbs |

`vtpm clone --template <id> --hostname <host>` turns a template into a bundle.
The errors are separate per noun, so "template not found" and "bundle not found"
tell you which one you named wrong.

Templates and bundles belong to the tenant of the user that makes them. You see
and use those of your own tenant only. On the host itself, over the Unix socket,
the operator works in the system tenant.

---

## Prerequisites

1. **swtpm and the VM firmware installed** on the node. Without `swtpm` and
   `swtpm_setup`, creating or starting a vTPM fails.

   | Distribution | Command |
   |---|---|
   | Debian, Ubuntu | `apt install ovmf swtpm swtpm-tools` |
   | RHEL, CentOS | `dnf install edk2-ovmf swtpm swtpm-tools` |

2. **The firmware variables file where the configuration says it is.** The
   default is `/usr/share/OVMF/OVMF_VARS_4M.fd`. If your distribution puts it
   somewhere else, set `ovmf-vars` (see "Configuring the node").
3. **A hostname for each bundle.** `--hostname` is required and must be a DNS
   name.
4. **A CA on the node, if the VM must attest.** Without one, bundles are created
   with no EK certificate.

---

## Configuring the node

The defaults work without any configuration. To change them, add a `vtpm:`
section to the platformd configuration file and restart `platformd`:

```yaml
vtpm:
  base-dir: /var/lib/trusted-platform/vtpm
  ovmf-vars: /usr/share/OVMF/OVMF_VARS_4M.fd
  pcr-banks:
    - sha256
    - sha384
  ek-algorithm: RSA
  secure-boot-key-size: 4096
  secure-boot-valid-years: 5
  secure-boot-common-name: "Example"
  secure-boot-organization: "Example Corp"
```

- **Keep `sha256` in `pcr-banks`.** Quotes, sealing and the PCR commands use the
  SHA-256 bank.
- **Every bundle and every template gets its own Secure Boot keys.**
  `secure-boot-keys-dir` must exist if you set it, but no keys are read from it.
  To share keys between VMs, clone them from one template.
- **Protect `base-dir`.** It holds the TPM state and the Secure Boot private
  keys, unencrypted. `platformd` creates `bundles/` and `templates/` in it for
  its own user only.
- **If `platformd` logs "vTPM service creation failed"**, a value in this section
  was refused. The daemon runs, but no vTPM operation works until you fix it.

Every key and its default is in [engineering.md](engineering.md) §7.

---

## Creating a vTPM

Directly:

```bash
platformctl vtpm create --hostname web-01 --ek-algorithm ECC
```

The daemon names the bundle `<hostname>-<unix-nanoseconds>` and the command
prints that id. The examples below call it `web-01-tpm`.

Or from a template, which is the better habit when you have a fleet:

```bash
platformctl vtpm template create --id uefi-sb-ecc \
    --description "UEFI Secure Boot, ECC EK" --ek-algorithm ECC
platformctl vtpm clone --template uefi-sb-ecc --hostname web-02
```

**`--secure-boot` defaults to `true`** on both `vtpm create` and
`vtpm template create`. Note that this is the opposite of `compute create`,
where `--secure-boot` defaults to false. Secure Boot keys are generated and
enrolled **at bundle creation** and cannot be added to a bundle later. A clone
uses the keys of its template.

Decide the EK algorithm at creation too. It is an identity property, not a
runtime setting.

---

## Running it

```bash
platformctl vtpm start      --bundle-id web-01-tpm
platformctl vtpm is-running --bundle-id web-01-tpm
platformctl vtpm stop       --bundle-id web-01-tpm
```

`vtpm start` runs the vTPM for the commands on this page. A VM does not need it:
the compute service runs the vTPM of a VM itself.

A bundle can exist without running. **Every runtime operation on a stopped
bundle fails** with "vTPM not running" (409 on REST, `FailedPrecondition` on
gRPC) — that is "not started", not "broken".

---

## Quoting

```bash
platformctl vtpm quote --bundle-id web-01-tpm \
    --nonce 9f86d081884c7d659a2feaa0c55ad015 \
    --pcrs 0,1,7
```

**`--nonce` is required and is not generated for you.** `container attest`
generates one; `vtpm quote` does not. A quote without a fresh nonce proves
nothing about *when* the measurement was taken, so use one you generated or one
the verifier gave you — never a constant checked into a script. It is hex, and at
most 64 bytes.

---

## Sealing and unsealing

```bash
platformctl vtpm seal --bundle-id web-01-tpm \
    --data "$(base64 -w0 secret.bin)" --pcrs 0,7 --auth-value "$AUTH"

platformctl vtpm unseal --bundle-id web-01-tpm \
    --sealed-data "$SEALED" --auth-value "$AUTH"
```

Three things people get wrong:

**Encodings differ between flags.** `seal --data` and `unseal --sealed-data` are
base64; `pcr extend --data` and `quote --nonce` are hex. Read the flag.

**`--pcrs` on seal binds the blob to those PCR values.** It unseals only while
they still match. That is the point — and it is also why an unseal that worked
yesterday fails after a firmware or bootloader change. Sealing to PCRs is a
deliberate fragility.

**`--auth-value` must match between seal and unseal**, and it is a secret. Do
not type it as a literal argument in an interactive shell; a shell with history
will record it.

---

## PCRs

```bash
platformctl vtpm pcr read   --bundle-id web-01-tpm --pcr-index 7
platformctl vtpm pcr extend --bundle-id web-01-tpm --pcr-index 16 --data deadbeef
```

`--pcr-index` (0-23) is required on both. `--data` on extend is **hex**.

---

## Moving a vTPM between hosts

```bash
platformctl vtpm export web-01-tpm --output ./web-01-tpm.tar.gz
platformctl vtpm import ./web-01-tpm.tar.gz
```

Stop the vTPM before you export it. An export of a running vTPM succeeds, but
the archive can hold an older TPM state than the one in use. The import keeps the
bundle id and is refused if that id already exists on the target. The archive may
be at most 256 MiB, both as a file and unpacked. The user that imports it must
belong to the tenant that the bundle belongs to.

`vtpm export` refuses to replace an existing file. With `--overwrite` it replaces
the file and keeps its owner, group and mode. An export that
the daemon refuses leaves the existing file as it was.

The archive carries the vTPM's identity, its NVRAM, its sealed data and its
Secure Boot private keys, and it is **not encrypted**. **Treat it as key
material.** Anyone with the archive has the VM's root of trust. After a move,
delete the bundle on the old host, so that the identity exists only once.

Export and import stream (they are streaming RPCs underneath) because a bundle
does not fit in a single message.

---

## Troubleshooting

**"Bundle not found" for a bundle that is there.**
The bundle belongs to another tenant than your user. Use a user of that tenant.

**A runtime operation says the vTPM is not running.**
The swtpm daemon is not running for that bundle. `vtpm start --bundle-id ...`.

**"swtpm socket ... unavailable".**
The platform's own `tpm:` setting names a swtpm socket that is not there. This
is the node's TPM, not a bundle's.

**"is not a TPM character device" or "is not a unix domain socket".**
The configured TPM path is the wrong kind of thing — a hardware device path
pointing at a socket, or the reverse. The platform type-checks the path before
opening it so this reports as a configuration error rather than an unreadable
open.

**"no TPM detected" or "hardware TPM device ... unavailable".**
The node itself has no TPM to talk to; this is not about a bundle. Check that
the device or the swtpm socket in the `tpm:` setting exists and is readable.

**"failed to open TPM device".**
Found it, could not open it. Permissions, or something else holds it.

**A bundle exists but attestation fails.**
Check whether it has an **EK certificate**, not just an EK. A bundle created on
a node without a CA has none. Create it again on a node with a CA.

**Validation reports a checksum mismatch.**
The checksums are those of the bundle when it was created. A vTPM that has run
since then has changed its state, so a mismatch is expected for it. A cloned
bundle has no checksums, so validation cannot find a change in it.

**A create or clone refuses the hostname.**
Supply `--hostname` with a DNS name: letters, digits, hyphens and dots.

**A quote or PCR read succeeds but the values are not what you expect after a
restart.**
PCRs reset. Anything sealed to them needs the same measurements to be re-made.

---

## One thing to be aware of

The MCP tool surface is duplicated: `vtpm_seal` and `vtpm_bundle_seal` name
the same operation. **Both names work, and they behave the same.** Each of the
nine `vtpm_bundle_*` tools runs its short-named twin and needs the same scope.
The two differ only in argument names: the bundle tools take `bundle_id`
where the short names take `name`. The full mapping is in [api.md](api.md) §5.

---

## Where to go next

- [cli.md](cli.md) — every verb and flag
- [api.md](api.md) — every capability on every transport
- [architecture.md](architecture.md) — templates, bundles, target resolution
- [`docs/attestation/`](../attestation/) · [`docs/compute/`](../compute/) ·
  [`docs/tpm/`](../tpm/)
