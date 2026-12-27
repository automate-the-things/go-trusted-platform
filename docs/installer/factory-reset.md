# TPM Factory Reset on First Boot

> **Status: REFERENCE** · Last verified: 2026-12-27
> The `factory-reset-on-firstboot`, `force-clear-via-ppi`, `allow-missing-ek-certificate` and `recovery-key-strategy` installer settings: what each does to the TPM and the recovery passphrase.

## What it is

`disk.encryption.tpm.factory-reset-on-firstboot` is an installer-config flag
that controls whether `firstboot` issues a destructive `TPM2_Clear` before
provisioning the platform's TPM keys.

It governs first boot only. The installer attempts a `TPM2_Clear` of its own
(`clearTPM`, `pkg/installer/installer.go`) on every install except an image
build and a `diskless-nbd` node, whatever the flag says. A failure there does
not stop the install; on dictionary-attack lockout the installer schedules a
firmware clear and resets the machine.

| | Behaviour |
|---|---|
| `factory-reset-on-firstboot: false` (Go default) | `firstboot` calls `FactoryReset(nil)`. On a TPM a previous install owned, `tpmowner.Prepare` first proves the SO PIN and returns the owner auth to empty; each persistent handle is then evicted under that empty auth. **Fails with `tpmowner.OwnerAuthRejectedError`** if the owner hierarchy auth is a value the configured SO PIN does not match. |
| `factory-reset-on-firstboot: true` (most reference templates) | `firstboot` calls `FactoryResetWithClear(nil)`. **TPM2_Clear via the LOCKOUT hierarchy with empty auth runs FIRST**, then the regular eviction pass. The Clear resets owner / endorsement / lockout hierarchy auths to empty AND wipes all persistent objects in those hierarchies. Manufacturer EK certificates in the Platform hierarchy are preserved. |

A failed reset does not stop `firstboot` by itself. If the TPM is still owned
after a failed clear, the owner-auth proof that follows decides whether
provisioning continues.

Two more keys of `disk.encryption.tpm` change this step:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `force-clear-via-ppi` | bool | `false` | When the clear fails with an authorization or lockout error, `firstboot` asks the firmware to clear the TPM through the UEFI Physical Presence Interface and reboots. It does this once: the marker `tpm2/ppi-clear-attempted` on the EFI partition stops a second reboot. It has an effect only with `factory-reset-on-firstboot: true`. |
| `allow-missing-ek-certificate` | bool | `false` | Accept a TPM without an EK certificate, for example a software TPM. When it is `false`, `firstboot` refuses such a TPM before it changes anything. |

## Why two modes

`TPM2_Clear` is destructive. It rolls back any state a previous owner — or a
previous failed run — left in the TPM. `firstboot` therefore clears only when
the configuration asks for it:

* The Go library function `FactoryReset()` evicts the platform's handles and does not clear.
* The Go library function `FactoryResetWithClear()` clears first, then evicts.
* Which one `firstboot` calls is decided **by the installer config**, not by Go.

## When to enable

Set `factory-reset-on-firstboot: true` when:

* You are deploying to **fresh hardware** that has not been provisioned by this
  platform before.
* You are **first-time provisioning** newly-purchased servers.
* You are **recovering from a stuck TPM** where a previous failed install
  attempt left owner-hierarchy auth set to an unknown value. Every
  retry without the clear then stops at the owner-auth proof.
* Your reference architecture ships fresh ISO images to fresh nodes.

Most reference templates under `configs/platform/templates/` set it `true`.

## When to disable

Set `factory-reset-on-firstboot: false` when:

* You want first boot to **refuse a TPM whose owner auth it cannot prove**
  instead of clearing it.
* You are testing the firstboot retry logic and want to assert that the
  non-destructive path fails the way you expect.

`false` does not preserve existing TPM state through a reinstall, because the
installer has already attempted its own clear.

## What gets cleared, what's preserved

`TPM2_Clear`:

| Hierarchy | Cleared |
|---|---|
| Owner | YES — auth → empty, all persistent objects evicted, all NV indexes in TPM_RH_OWNER undefined |
| Endorsement | YES — auth → empty, all persistent objects evicted, all NV indexes in TPM_RH_ENDORSEMENT undefined |
| Lockout | YES — auth → empty, dictionary attack lockout state reset |
| Platform | NO — preserved. This is where manufacturer EK certificates live. |

After Clear, the EvictControl pass in `FactoryResetWithClear` runs as a
defense-in-depth: any TCG-standard EK persistent handles (`0x81010001` RSA,
`0x81010002` ECC P-256) and EK certificate NV indices (`0x01C00002`,
`0x01C0000A`, etc.) are explicitly preserved.

## Two-phase provisioning (important)

TPM sealing is **deferred to the first production boot** — it does NOT run
in the installer environment. This matters because PCR values measured
during the installer (Alpine autoinstall kernel + its initrd) do not match
PCR values measured during the production UKI. If the installer tried to
seal against its own PCRs, every subsequent production boot would fail
`TPM2_Unseal` with a policy-check error.

### Phase A — installer

`pkg/installer/installer.go` `prepareLUKSKeyForTPM()`:

1. Generates a random 32-byte LUKS key and a recovery passphrase
2. Adds both to the LUKS2 root, which the disk step formatted with the configured
   passphrase in slot 0: **slot 1 = LUKS key**, **slot 2 = recovery passphrase**
3. Creates an ephemeral 100 MB LUKS2 container at `/boot/efi/tpm2/installer.luks`
   (password `"forensic-protection-only"` — model is wipe-before-exposure,
   not confidentiality)
4. Writes `luks-key.bin`, `recovery-key.txt`, and `etc/trusted-platform/config.yaml`
   inside the container
5. Installs the production UKI
6. Reboots

At this point nothing is provisioned in the TPM and nothing is sealed. The
installer's own clear, described above, is the only step of Phase A that aims to
change the TPM.

### Phase B — first production boot

`platform-initrd` opens `installer.luks` and unlocks the root with the key in it.
After the switch to the real root, the OpenRC service `tpm-firstboot-seal` runs
`platformctl firstboot`, which calls `FirstbootSealStrategy.Unlock()`
(`pkg/firstboot/strategy.go`):

1. `CanUnlock()` detects first boot via two intrinsic state signals:
   - `/boot/efi/tpm2/installer.luks` exists (set in Phase A)
   - no sealed-blob files exist yet
2. Opens the installer container, reads the LUKS key and recovery passphrase
3. Runs `provisionInsideInstaller()`:
   - resolves the SO PIN from `platform.so-pin`, the one platformd presents:
     a literal as configured, or a `kms://…?ensure=true&enc=numeric&len=<n>`
     reference generated and staged at `/run/platform/firstboot-handoff/so-pin`
     for platformd to store at its kms path
   - refuses a TPM that carries no EK certificate, before it touches the TPM,
     unless `allow-missing-ek-certificate` is `true`
   - with `factory-reset-on-firstboot: true`, calls `FactoryResetWithClear`
   - runs `tpmowner.Prepare`; on a TPM that is still owned, it proves the SO PIN
     and returns the owner auth to empty
   - with `factory-reset-on-firstboot: false`, calls `FactoryReset`
   - `Install()` with a nil SO PIN (EK + SSRK + platform policy + IAK +
     IDevID), and creates the **Platform KeyStore SRK** (default
     `0x81000002`) through the same `pkg/platform` keychain path platformd
     uses — platformd then adopts the fully-provisioned TPM instead of
     re-provisioning it
   - sets the owner hierarchy auth to the SO PIN with
     `TPM2_HierarchyChangeAuth` (`tpmowner.TakeOwnership`); the endorsement
     and lockout auth stay empty
     ([TPM engineering](../tpm/engineering.md) §4 item 5)
4. Seals the LUKS key **under the Platform KeyStore SRK**, or under
   `disk.encryption.tpm.handle` when that key is set, to **live
   production PCRs** via `sealKeyToTPM()` (correct environment because we
   are inside the production UKI)
   and kills keyslot 0, the installer passphrase
5. Unlocks the LUKS root partition using the LUKS key, if it is not open
6. Copies installer state to the root filesystem
7. Applies `recovery-key-strategy` (see next section)
8. Closes the container and **keeps** `installer.luks`

If a step fails, the boot continues and the service runs again at the next boot.
The next boot that unlocks with `TPM-PCR` proves the seal, and
`platform-initrd boot` then wipes the container securely (`sealConfirmation`,
`pkg/boot/commands`).

### Phase C — platformd first run (post-pivot)

`pkg/app/firstboot_handoff.go` `(*App).ConsumeFirstbootHandoff()`:

When `recovery-key-strategy=escrow`, Phase B stages the recovery passphrase
at `/run/platform/firstboot-handoff/recovery.key` (tmpfs, 0600, root only).
On first platformd startup, `serve.go` calls `ConsumeFirstbootHandoff`,
which:

1. Reads the staged passphrase
2. Stores it in the tenant secret store at
   `tenants/{tenant}/nodes/{node}/secrets/luks/recovery`
3. Writes an audit breadcrumb at
   `tenants/{tenant}/nodes/{node}/params/firstboot/escrowed_at`
4. Shreds and unlinks the tmpfs file, also when the store step failed

If the store step fails, platformd logs the error and starts anyway, but the
passphrase is no longer available to it. Slot 1, the TPM-sealed key, still
unlocks the root.

The tmpfs directory does not survive a reboot, so the handoff is
single-consumer by construction.

## recovery-key-strategy

Controls what happens to the LUKS recovery passphrase (slot 2) at the end
of Phase B.

```yaml
disk:
  encryption:
    tpm:
      enabled: true
      factory-reset-on-firstboot: true
      recovery-key-strategy: escrow   # destroy | escrow  (default: escrow)
```

| Strategy | Phase B action | Phase C action | Post-first-boot state |
|---|---|---|---|
| `destroy` | `luks2.KillSlot(2)` | nothing | Only slot 1 (TPM-sealed) can unlock. Passphrase is unrecoverable. |
| `escrow` (default) | stage at tmpfs handoff | store at `tenants/{t}/nodes/{n}/secrets/luks/recovery`, shred tmpfs | Slot 2 still valid. Authorized operator can retrieve the passphrase from the secret store for break-glass recovery. |

### When to use `destroy`

- Kiosk / single-purpose appliances where human recovery is not expected
- Fully unattended deployments with golden-image reprovisioning as the
  recovery path
- Strict compliance environments that forbid any out-of-band recovery

### When to use `escrow`

- Default for all general-purpose deployments
- Environments where an authorized operator needs a break-glass path in
  case TPM state becomes unusable (failed firmware update, board swap,
  hierarchy auth drift)
- Multi-tenant deployments where recovery is gated by a secret store ACL

## Wire path

```
installer.yaml
  disk:
    encryption:
      tpm:
        enabled: true
        factory-reset-on-firstboot: true    # ← TPM2_Clear opt-in
        recovery-key-strategy: escrow        # ← destroy | escrow
              ↓
pkg/installer/types.go          TPMSealConfig.FactoryResetOnFirstBoot
                                TPMSealConfig.RecoveryKeyStrategy
              ↓
pkg/firstboot/strategy.go       FirstbootSealStrategy.shouldFactoryResetWithClear()
                                FirstbootSealStrategy.applyRecoveryKeyStrategy()
              ↓
go-xkms/pkg/tpm2/provision.go   TPM2.FactoryResetWithClear() → TPM2.Clear() + eviction
go-luks2/pkg/luks2              luks2.KillSlot(slot=2)        (destroy)
              ↓
tmpfs handoff                   /run/platform/firstboot-handoff/recovery.key  (escrow)
              ↓
pkg/app/firstboot_handoff.go    (*App).ConsumeFirstbootHandoff()
              ↓
tenant secret store             tenants/{t}/nodes/{n}/secrets/luks/recovery
```

## platformd's seal-preservation gate

platformd's startup carries its own TPM recovery path (`InitTPM`,
`pkg/app/app.go`): when it decides the TPM needs provisioning, it
factory-resets first. That path is **gated on the ESP seal artifacts**: when
`seal-platform.pub`/`.priv` exist, a TPM-sealed LUKS unlock is in play, and
platformd runs only the seal-preserving repair: the idempotent, non-clearing
`Install`, which creates only what is missing — no `TPM2_Clear`, and no
`FactoryReset` either, since its evict pass would remove the Platform
KeyStore SRK the seal is parented under. `ProvisionPlatform` is skipped
entirely, because its `TPM.Provision` begins with `TPM2_Clear`. A missing
Platform SRK is recreated later by `InitPlatformKeyStore` through the
`pkg/platform` keychain. The repair also never requests `PlatformPolicy`
from `Install`: `CreatePlatformPolicy` extends the platform PCR
unconditionally, and by the time the repair runs `OpenTPM` has already
restored a zero PCR — a second extension would leave the existing Platform
SRK's PCR policy branch unsatisfiable for the rest of the boot. The repair
inspects the PCR itself and extends exactly once, only when it is
demonstrably still zero, failing typed when its state cannot be read.

The artifact probe is TRI-STATE (`probeTPMSealArtifacts`): present, absent,
or indeterminate. Absence is answered only against a mounted, VERIFIED ESP
whose artifacts demonstrably do not exist — verified means the filesystem
at the mount point is mounted from a `/dev` block device, is vfat (the only
filesystem an EFI System Partition can be), and carries the `EFI/`
directory every ESP this platform booted from necessarily has. A
mount-point string match alone proves nothing: an empty tmpfs or the wrong
partition at `/boot/efi` would otherwise make the artifacts' absence look
like proof while the real seal sits on the unmounted ESP. The in-process TPM
simulator is the one exception: it cannot hold a seal across a restart, so the
probe answers absent without reading the ESP. An unmounted or
unverified ESP or an unreadable artifact path is INDETERMINATE, and `resolveTPMRecovery` turns
that into a typed startup error (`ErrTPMSealStateUnknown`) telling the
operator to make the ESP readable — never a guess in either direction.
Guessing "present" would silently substitute the partial repair for full
provisioning on a fresh node (no hierarchy auth, no CA, no enrollment)
while reporting success; guessing "absent" would run `TPM2_Clear` against a
possibly real seal. The recovery decision also carries the CAUSE: Platform
SRK policy drift beside a present seal is a typed `ErrTPMSealPolicyDrift`
startup error — the install-only repair cannot recreate the seal parent,
so continuing would adopt an SRK whose policy-authorized operations all
fail; the operator restores the prior PCR state, or unlocks with the
recovery key and removes the ESP seal artifacts to authorize
re-provisioning. platformd never runs `TPM2_Clear` and never schedules
the UEFI PPI ForceClear + warm reset unless the seal is proven absent — a
Clear regenerates the storage primary seed and permanently strands the seal
(`TPM_RC_INTEGRITY` on every subsequent unseal). The PPI escalation also
syncs its `/var/lib/tpm2/ppi-clear-attempted` loop sentinel to disk before
the SysRq reset: SysRq-b does not flush filesystems, and a lost sentinel would
turn the bounded escalation into a reboot loop.

Adoption is completed, not just tolerated: firstboot creates the identity
HANDLES (IAK/IDevID), but it does not import the EK
certificate, issue the IAK/IDevID certificates (ACME device enrollment or
local TCG-CSR signing), or activate the node. After an adoption or a
seal-preserving repair, `InitTPM` checks the TPM certificate store
(`platformIdentityComplete`) and, when the certificates are missing, runs
`CompletePlatformIdentity` — the non-destructive tail of
`ProvisionPlatform` (CA init, EK cert import, certificate issuance /
enrollment, attestation, activation) with no `TPM2_Clear` and no
hierarchy-auth change. Issued IAK/IDevID certificates are persisted to the
TPM certificate store (`ProvisionIAKCert` / `ProvisionIDevIDCert`), which
is both what the daemon's IDevID API serves and what marks the identity
complete on subsequent boots.

## Recovery from a stuck TPM without changing the flag

If a node was deployed with the flag set to `false` and the install failed
because the TPM has stale owner auth — including a reboot between firstboot
and platformd's first start, which loses a generated SO PIN still on the
firstboot tmpfs handoff ([TPM engineering](../tpm/engineering.md) §4
item 5) — you can recover from the running OS without re-deploying:

```bash
# Pure-Go path (recommended):
platformctl tpm clear --device /dev/tpm0 --force --confirm

# That uses the UEFI Physical Presence Interface (PPI) to schedule a clear
# via the firmware on next boot. The system reboots; the firmware processes
# the request and clears the TPM. Most Supermicro firmwares process the
# request without prompting; some require operator confirmation at the
# BIOS Setup screen via iKVM HTML5.
#
# After reboot, retry firstboot:
platformctl firstboot --luks-device /dev/sdaN --debug
```

This is **only** for recovery — for routine deployments, set the installer
config flag and let the Go code handle it.

## LUKS keyslot layout

For reference, the installed root LUKS header ends up with the following
layout after a successful first production boot:

| Slot | Contents | Lifetime |
|---|---|---|
| 0 | installer passphrase | killed by firstboot as soon as the sealed key is written (`killInstallerKeyslot`) |
| 1 | TPM-sealed LUKS key | steady-state unseal path |
| 2 | recovery passphrase | kept if `escrow`, removed if `destroy` |

The constants are defined in `pkg/firstboot/strategy.go` as
`luksSlotTPMKey` and `luksSlotRecovery` — any code that adds or removes
keyslots MUST use those constants.
