# Firmware Trust — Architecture

> **Status: NORMATIVE** · Scope: `pkg/uefi/`, `pkg/uefi/firmware/`, `pkg/bootonce/`, `pkg/secureboot/`, `pkg/uki/`, `pkg/authenticode/`, `pkg/modulesign/`, `pkg/firmware/avr/attestation/` · Last verified: 2026-12-29
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. The problem

A node that boots an image nobody signed has no root of trust to attest *from*.
Every measurement the platform later collects — PCR quotes, IMA logs, workload
admission — is only as meaningful as the first link: did the firmware refuse to
run anything the platform did not authorise?

Making firmware enforce that is easy. Making it enforce that **without bricking
the machine** is the hard part, and it is what this feature is shaped around. A
Platform Key written into firmware is irreversible from software: once PK is
enrolled, the firmware runs only what chains to the enrolled `db`, and if the
image on disk is not one of those, the node is a paperweight until somebody
walks up to it.

## 2. The shape chosen

Four independent pieces, deliberately kept separable, plus one gate that binds
them:

| Piece | What it produces |
|---|---|
| **Key material** (`pkg/secureboot`) | PK, KEK and DB keypairs, and the stable kernel module-signing key |
| **Boot payload** (`pkg/uki`) | One PE/COFF executable holding kernel + initramfs + cmdline |
| **Signature** (`pkg/authenticode`) | An Authenticode/PKCS#7 signature embedded in that PE |
| **Firmware state** (`pkg/uefi`, `pkg/uefi/firmware`) | The PK/KEK/db/dbx variables, in an OVMF NVRAM file or in live efivarfs |
| **The gate** (`uefi.VerifySignedUKI`) | Proof that the signature on the payload was made by exactly the certificate about to be enrolled |

The gate is the design. Nothing writes a Platform Key until the image the
firmware will be asked to boot has been shown to verify against the `db`
certificate that write depends on. On live firmware PK is written **last**, so
every failure before it leaves a node that still boots unsigned.

A fifth piece, `pkg/modulesign`, hangs off the same trust idea one layer down:
the kernel's own keyring, which is a **separate trust root** from UEFI Secure
Boot and is enforced at module load time rather than at boot.

### 2.1 Two enrollment targets, one key set

The same PK/KEK/DB certificates are enrolled two different ways depending on
what the firmware is:

- **Virtual (OVMF)** — the variable store is a *file* (`OVMF_VARS.fd`). The
  platform parses the firmware volume and rewrites variables directly
  (`pkg/uefi/nvram.go`, `pkg/uefi/enrollment.go`).
- **Bare metal** — the variable store is the running firmware, reached through
  the `efivarfs` pseudo-filesystem. Writes are time-based authenticated
  variables (`pkg/uefi/efivars_enroll.go`).

They share the ESL encoder (`pkg/uefi/esl.go`) and the GUID table
(`pkg/uefi/guid.go`). The write order `db → KEK → PK` matters only on live
firmware, where each variable is a separate write; the NVRAM path changes all
three in memory and saves the file once. The two do **not** share a code path,
because the failure modes are not the same: a corrupt NVRAM file is
recoverable by deleting a file, a corrupt live variable store is a service call.

## 3. Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Shell out to `sbsign`, `sbverify`, `efitools`, `virt-fw-vars`** | The signer has to run inside an installer initramfs and inside a container-built ISO, where none of those tools are guaranteed present. Worse, an external binary takes a *file* private key — it cannot drive a hardware- or KMS-resident signer. `pkg/authenticode` signs through a `crypto.Signer` so the key can stay in a TPM or in the control-plane KMS. |
| **Write `SetupMode` and `SecureBoot` into the OVMF variable store** | They are firmware-**derived**, not persisted policy: EDK2 recomputes both from PK presence at every boot. Persisting them was worse than redundant — they carry no `TIME_BASED_AUTHENTICATED_WRITE_ACCESS`, so they serialised with a 32-byte header inside an authenticated store and faulted the EDK2 variable driver with `#UD` on the next boot. `EnrollKeys` writes `PK`, `KEK` and `db` and nothing else. |
| **Enroll PK first** (it is the root, so enroll the root first) | Writing PK is precisely what takes the firmware out of Setup Mode and arms enforcement. Enrolling it first means a later `db` failure produces a node that enforces Secure Boot against an empty signature database. `EnrollKeysToEfivars` writes `db → KEK → PK`, PK last. |
| **Enforce first, verify the image afterwards** | That is the brick. `uefi.VerifySignedUKI` runs *before* any variable is written and requires two things: the UKI's Authenticode signature is valid, **and** its embedded certificate is byte-identical to the `db` certificate about to be enrolled. Passing that gate is what makes enrollment provably non-stranding. |
| **Ship the DB private key to each node** | A private key that traverses the network is a private key you no longer control. `resign-mode: remote` keeps it in the control-plane KMS and round-trips only the digest (`secureboot.NewKMSSigner`, `installer.RemoteSignerResolver`); `XKMSConfig.ResignMode == ResignModeRemote` forces `ExportKeys = false` so the export path cannot be re-enabled by accident. |
| **Generate a fresh DB key when the kernel is updated** | The new key would not be in the firmware's `db`, so the freshly signed UKI would be refused and the node would not boot. `installer.resolveRebuildSigner` returns a typed error and the rebuild aborts, leaving the working UKI in place, rather than falling back to generation. |
| **Use the kernel's own EFI stub as the UKI base PE** | `CONFIG_EFI_STUB` reads `LoadOptions` from `EFI_LOADED_IMAGE_PROTOCOL`; it does **not** read PE sections. A UKI built on it boots with no command line and no initrd and hangs silently. The base PE is systemd-stub (`uki.DefaultStubPath`), which is what reads `.linux`, `.initrd` and `.cmdline`. |
| **Reuse the Secure Boot DB key as the kernel module-signing key** | Different trust root, different enforcement point. Module signatures are checked against the kernel's `.builtin_trusted_keys` at `insmod` time, not by firmware at boot. They are also produced in bulk (`CONFIG_MODULE_SIG_ALL` signs thousands of in-tree modules) inside a standalone build container with no KMS reachable, so the module key is a stable operator-provisioned PEM file, not a KMS-resident key. |
| **Sign compressed modules in place, without decompressing** | The kernel decompresses a `.ko.gz`/`.ko.zst` *before* checking the appended signature, so a signature over the compressed bytes verifies against nothing. `pkg/modulesign` decompresses, signs the decompressed image, and recompresses with the same codec. `.ko.xz` returns `ErrUnsupportedCompressionCodec` rather than silently producing an unloadable module — there is no pure-Go xz codec in the module graph and an installer signer cannot shell out. |
| **Implement key storage in this repository** | go-xkms owns all hardware and cloud crypto. Every key operation here goes through `go-quicbaas/sdk/go/xkms` — `KeyProvider`, `KeyAttributes`, `ServiceKey`, `ServiceSaveCertificate`. This repo assembles envelopes (Authenticode PKCS#7, kernel CMS) around signatures produced elsewhere. |
| **Expose Secure Boot enrollment as a daemon RPC** | An RPC that writes a Platform Key writes it into *the firmware of the machine running the daemon*. Exposed remotely, that is a one-call brick primitive with no physical-presence requirement. Enrollment stays a local CLI verb with a dry-run default; only the half that is genuinely a service — signing a digest with the control-plane DB key — is on the transports (see [api.md](api.md)). |

## 4. Component boundaries

| Piece | Package / path | Owner |
|---|---|---|
| UEFI data structures: GUIDs, `EFI_SIGNATURE_LIST`, firmware volume and variable store parsing | `pkg/uefi/guid.go`, `esl.go`, `nvram.go`, `types.go` | this repo |
| OVMF NVRAM-file enrollment + enrollment status | `pkg/uefi/enrollment.go` | this repo |
| Live-firmware (efivarfs) enrollment, status read, verify-before-enforce gate | `pkg/uefi/efivars_enroll.go`, `efivars_status.go` | this repo |
| Raw runtime EFI variable read/write/delete/list; `TRUSTED_PLATFORM` marker | `pkg/uefi/firmware/efivars.go`, `trusted_platform.go` | this repo |
| Load options: the content of a `Boot####` variable, encoded and decoded | `pkg/uefi/bootentry.go` | this repo |
| Starting a staged image once, by the firmware's own means | `pkg/bootonce/bootonce.go`, `uefi.go`, `uboot.go` | this repo |
| PK/KEK/DB generation, key paths, remote DB signer, module-signing key | `pkg/secureboot/keychain.go`, `kms_signer.go`, `modulekey.go` | this repo (**keys live in go-xkms**, see below) |
| UKI construction (Go PE patcher and objcopy) and parsing | `pkg/uki/builder.go`, `builder_objcopy.go`, `parser.go`, `pe.go` | this repo |
| Authenticode PE/COFF signing, verification, certificate extraction | `pkg/authenticode/authenticode.go`, `pe.go` | this repo |
| Kernel module detached-CMS signing and compression handling | `pkg/modulesign/modulesign.go`, `cms.go`, `compress.go` | this repo |
| **Key storage and every private-key operation** | `go-quicbaas/sdk/go/xkms` → **go-xkms** | **not this repo** |
| **Certificate issuance** | the platform CA — [`docs/ca/`](../ca/) | this repo, separate feature |
| Install-time signing, enrollment and the never-brick kernel-update rebuild | `pkg/installer/installer.go`, `pkg/installer/uki_rebuild.go` — [`docs/installer/`](../installer/) | this repo, separate feature |
| Control-plane digest signing for `resign-mode: remote` | `pkg/provisioning/configdelivery/sign.go` — [`docs/provisioning/`](../provisioning/) | this repo, separate feature |
| ISO key staging (`<iso-root>/secure-boot-keys/`) | `pkg/iso/customize.go` | this repo, separate feature |
| OVMF enrollment for guest VMs | `pkg/qemu/secureboot.go` — [`docs/vtpm/`](../vtpm/) | this repo, separate feature |
| Runtime file measurement (PCR 10) | `pkg/ima/` — [`docs/ima/`](../ima/) | this repo, adjacent feature |
| Quote collection and policy evaluation over the resulting PCRs | `pkg/attestation/` — [`docs/attestation/`](../attestation/) | this repo, adjacent feature |

### The key-ownership boundary, stated precisely

**No private key is implemented here.** `secureboot.XKMSManager` constructs an
xkms backend, asks it to generate a key, and gets back a `crypto.Signer`;
`authenticode.Signer` holds an `xkmssdk.KeyProvider` and calls
`keystore.Signer(ctx, attrs).Sign(...)`; `modulesign.SignModule` takes an
injected `crypto.Signer` and never sees key bytes at all. The backend
vocabulary — `StoreSoftware`, `StorePKCS11`, `StoreTPM2`, `StoreAWSKMS`,
`StoreAzureKV`, `StoreGCPKMS`, `StoreVault` — is go-xkms's, reached through the
go-quicbaas SDK. `backendToStoreType` maps an unknown backend type to
`StoreSoftware` without an error; only `createXKMSBackend` refuses an
unsupported type.

There is one exception: `XKMSManager` keeps a
`rawBackend *xkmssdk.SoftwareBackend` so it can export an RSA private key to
`<keys-dir>/DB.key` when `ExportKeys` is set, because the installer's
offline/`local` path needs a file key on the media. `ResignModeRemote` forces
`ExportKeys` off.

## 5. Data flow

### 5.1 Building and signing a boot payload

```
kernel + initramfs + cmdline
        │
        ▼  uki.NewBuilder / NewObjcopyBuilder
   base PE: systemd-stub (NewBuilder) or the kernel (NewObjcopyBuilder)
        │  + .osrel .cmdline .ucode .splash .linux .initrd .dtb .sbat
        ▼
   unsigned UKI (PE/COFF)
        │
        ▼  authenticode.Signer.SignFile
   Authenticode digest ──▶ SPC content ──▶ authenticated attributes
                                                │ digest only
                                                ▼
                                    crypto.Signer  (go-xkms backend:
                                    software file, TPM 2.0, PKCS#11,
                                    cloud KMS — or the control-plane
                                    KMS over the network)
                                                │ signature
                                                ▼
   PKCS#7 SignedData embedded in the PE certificate table
        │
        ▼
   signed UKI at /boot/efi/EFI/BOOT/BOOTX64.EFI  (BOOTAA64.EFI on aarch64)
```

Only the digest crosses the key boundary. That is what makes the same code path
work for a file key, a TPM key, and a key that lives on another machine.

### 5.2 Remote signing — the only part that crosses a host boundary

For `resign-mode: remote`, with a remote signer configured and reachable at
install, the DB key stays in the KMS:

1. The node computes the Authenticode digest locally.
2. It sends `{ek_serial, mac_address, eab_key_id, eab_hmac, nonce, ek_cert, digest, key_ref}`
   to the control plane. Pre-enrollment this is
   `POST /api/v1/provisioning/sign`; post-install it goes over the node's
   IDevID-authenticated platform client to the KMS `Sign` RPC.
3. The control plane consumes the single-use nonce, validates the EAB
   credential, matches a device profile, and verifies the presented EK
   certificate against the profile binding — **all before the digest is signed**.
4. It returns the signature plus the PEM DB certificate.
5. The node embeds both in the PE.

Persisted state on that path belongs to config delivery (nonces, provisioning
sessions, device profiles), not to this feature.

### 5.3 Enforcing

```
platformctl secure-boot enroll        (dry run — writes nothing)
        │
        ├─ gate 1: efivarfs mounted?            else ErrEfivarsUnavailable
        ├─ gate 2: firmware in Setup Mode?      else ErrNotSetupMode
        ├─ gate 3: PK.crt / KEK.crt / DB.crt load and parse?
        └─ gate 4: signed UKI Authenticode-verifies AND its embedded
                   certificate == the DB certificate?   else ErrUKIVerify
        │
        ▼  --commit
   write db   (defines what firmware will accept)
   write KEK
   write PK   ◀── this, and only this, arms enforcement
        │
        ▼
   read back SetupMode / SecureBoot / PK present
```

Every gate runs on the dry run too. A dry run that passes is a commit that will
work, minus the writes.

### 5.4 Starting a staged image once

`pkg/bootonce` makes the firmware start a staged image once and leaves the
default image as it is, so any reset after that start brings the default back.
`bootonce.Firmware` has three operations: `Arm`, `Disarm` and `StartedOnce`. The
package has an implementation for UEFI, described here, and one for U-Boot's boot
count file ([factory-image](../factory-image/architecture.md)). It has no caller
yet: `platformd` does not arm a start.

```
Arm          write Boot####  "Trusted Platform (next)", not in BootOrder
             read it back
             write BootNext = ####
             read it back, and check that BootOrder does not list ####
reset        the firmware deletes BootNext and starts Boot####
StartedOnce  BootCurrent names that entry
Disarm       delete BootNext if it names that entry, then the entry
```

- **`BootOrder` and other boot entries are never written.** An entry belongs to
  the package when its description, its partition GUID and its file path all
  match. The number of a new entry is one that no entry, `BootOrder` or the
  current start uses.
- **A `BootNext` that names another entry is refused** with `ErrBootNextInUse`:
  arming would lose somebody else's request.
- **`BootNext` is deleted before the entry**, so it never names an entry the
  package has removed.
- The entry carries no optional data. The firmware hands that to the image as
  its load options, where systemd-stub can take it for a command line.
- The caller names the EFI system partition (`uefi.HardDrive`) and the image's
  path on it. The package does not look for the partition.

`bootonce.Select` takes the first mechanism the node has. With none it returns
`ErrBootOnceUnsupported`; it never falls back to starting the default entry. The
UEFI mechanism is present when efivarfs is available and `BootCurrent` is set. The
U-Boot mechanism is present when the boot count file is. U-Boot offers EFI
variables too, so on a U-Boot board the caller names that mechanism first.

### 5.5 What is persisted where

| Artefact | Location |
|---|---|
| PK/KEK/DB certificates (and DB key in `local` mode) | `<install-dir>/secure-boot/` — default `/etc/trusted-platform/secure-boot/` — or `<iso-root>/secure-boot-keys/` on install media |
| Keys and certificates inside the KMS | go-xkms storage (file, TPM, HSM, cloud) — not this repo |
| Enrolled `PK`/`KEK`/`db`/`dbx` | firmware NVRAM: an `OVMF_VARS.fd` file for VMs, live efivarfs on bare metal |
| Signed UKI | `/boot/efi/EFI/BOOT/` under the host architecture's boot file name (`BOOTX64.EFI`, `BOOTAA64.EFI`, …); a rebuild keeps the previous image beside it with the suffix `.prev` |
| Boot entry of a staged image and `BootNext` | firmware NVRAM, from `Arm` until `Disarm`; the firmware deletes `BootNext` at the start |
| Module-signing key | an operator path outside the repository, default `$HOME/.trusted-platform/secure-boot/module-signing-key.pem`, mode `0600` |
| `TRUSTED_PLATFORM` marker variable | firmware NVRAM under a platform-private vendor GUID |

## 6. Trust boundaries

**The Secure Boot key hierarchy is the trust boundary of the boot chain, and PCR
measurement and IMA policy are the trust boundary of everything after it.** Say
it that way round, because they fail differently: a Secure Boot failure means the
node does not run; a measurement failure means the node runs and cannot prove
what it is.

1. **PK → KEK → db.** PK is the firmware's root: it authorises KEK updates, KEK
   authorises db updates, db is the list of certificates whose signatures the
   firmware will honour on a boot image. The platform's PK and KEK are normally
   TPM-resident (`store: tpm2`) so they never leave silicon; DB is normally
   KMS-backed because it is the key that actually signs images, repeatedly, on
   every kernel update.
2. **Setup Mode is the write window.** Raw (unauthenticated) enrollment is only
   permitted while the firmware has no active PK. Both `EnrollKeysToEfivarsDir`
   and the CLI refuse with `ErrNotSetupMode` otherwise. Leaving Setup Mode is a
   one-way transition from software; getting back in requires physical or BMC
   access to the firmware setup menu.
3. **The verify-before-enforce gate is a trust boundary, not a convenience.**
   `uefi.VerifySignedUKI` compares `embedded.Raw` to `dbCert.Raw` byte for byte.
   A signature that is merely *valid* is not enough — it must be valid under the
   certificate that is about to become firmware policy.
4. **The digest boundary.** In `resign-mode: remote` the only thing that leaves
   the control plane is a signature; the only thing that reaches it is a digest
   plus an authenticated identity (EAB credential + single-use nonce + EK
   certificate). A node that has not enrolled cannot obtain a signature, and a
   replayed request fails on the nonce.
5. **PCR measurement.** Firmware measures itself and its configuration into
   PCRs 0–7 (Secure Boot state lands in PCR 7). The kernel command line is
   *inside* the UKI and therefore covered by the same signature. PCRs are what
   [`docs/attestation/`](../attestation/) quotes and what LUKS keys are sealed
   against (`installer.DefaultSealPCRs`: 7 and 11). This feature does not read or quote them — it
   determines what gets measured.
6. **IMA policy.** PCR 10 continues the chain into userspace runtime. The IMA
   policy that decides *what* is measured is itself installed by the same
   installer that signs the UKI, and the kernel parameters that turn it on
   (`ima=on`, `ima_policy=`, `ima_appraise=`) are embedded in the signed UKI's
   command line — so tampering with IMA configuration means re-signing the boot
   image. See [`docs/ima/architecture.md`](../ima/architecture.md).
7. **The kernel keyring is a separate root.** Module signatures chain to
   `.builtin_trusted_keys`, embedded at kernel build time from
   `CONFIG_MODULE_SIG_KEY`. UEFI Secure Boot has no say in it, and
   `CONFIG_MODULE_SIG_FORCE` has no runtime override — enforcement is a
   compile-time decision.
8. **Exported key material.** `<keys-dir>/DB.key` (mode `0600`) and the
   module-signing PEM bundle (mode `0600`) are private keys on disk. Anyone
   holding `DB.key` can sign a boot image the firmware will accept; anyone
   holding the module key can sign a kernel module that loads under
   `CONFIG_MODULE_SIG_FORCE`. Treat both as root-equivalent.
9. **Certificate verification in `pkg/authenticode` is signature verification,
   not trust verification.** `Verify` extracts the certificate embedded in the
   PKCS#7 blob and checks the signature under it. It builds no chain and consults
   no trust anchor. The binding to a trust anchor is `uefi.VerifySignedUKI`, or
   the firmware itself.

## 7. Failure posture

| Situation | Behaviour |
|---|---|
| No usable DB signing material at install | Warn, leave the UKI unsigned, continue. An unsigned UKI still boots a machine that is not enforcing. |
| `enforce: true` but firmware not in Setup Mode | Warn and skip. Never an aborted install. |
| Signed UKI fails the verify gate | Warn and skip enrollment. The node keeps booting. |
| `db` or `KEK` write fails | Abort before PK. Firmware stays in Setup Mode; the node boots unsigned. |
| PK write fails | Firmware stays in Setup Mode. Loud typed error. |
| Kernel update, DB signer unresolvable | **Hard error.** The rebuild aborts and the working UKI is left in place — the old kernel still boots. This is the one place that fails closed rather than degrading, because degrading here means an unbootable node. |
| The firmware does not keep the boot entry or `BootNext` as written, or lists the entry in `BootOrder` | `Arm` removes both and returns an error that matches `ErrBootOnceUnsupported`. The default image stays the next start. |
| `.ko.xz` module | `ErrUnsupportedCompressionCodec`; the file is left untouched rather than silently skipped. |

## 8. What this feature deliberately does not do

- **It does not store keys or perform private-key operations.** go-xkms does,
  through `go-quicbaas/sdk/go/xkms`.
- **It does not issue certificates.** The PK/KEK/DB certificates generated by
  `secureboot.XKMSManager` are **self-signed**, one per role, `IsCA: false`. The
  platform CA is a separate feature.
- **It does not validate certificate chains.** See §6.9.
- **It does not measure or quote.** [`docs/attestation/`](../attestation/) and
  [`docs/ima/`](../ima/) do.
- **It does not decide when to enforce.** `secure-boot.enforce` is operator
  policy; this feature only refuses to act on it when acting would be unsafe.
- **It does not offer a remote enrollment RPC.** By design — see §3.
- **It does not sign modules anywhere in the production path.** `pkg/modulesign`
  has no caller outside the tests, which check it against OpenSSL and a FIPS
  kernel. In-tree modules are signed by the kernel build itself. Out-of-tree
  module signing is a library capability with no CLI verb.
- **It does not sign, flash or update device firmware.** Microcontroller
  firmware (AVR, Cortex-M and ESP32) is the separate
  [trusted-firmware](https://github.com/automate-the-things/trusted-firmware)
  project. There is no Raspberry Pi or Android firmware support and no
  `platformctl firmware` command group. `pkg/firmware` holds only
  `pkg/firmware/avr/attestation`, which appraises the attestation evidence of a
  trusted-firmware device; see [avr-attestation.md](avr-attestation.md).

---

## Background: UEFI, Secure Boot keys and the shim

Background on UEFI Secure Boot, its keys and shim.

UEFI Secure Boot (SB) is a verification mechanism for ensuring that code launched by a computer's UEFI firmware is trusted. It is designed to protect a system against malicious code being loaded and executed early in the boot process, before the operating system has been loaded.

SB works using cryptographic checksums and signatures. Each program that is loaded by the firmware includes a signature and a checksum, and before allowing execution the firmware will verify that the program is trusted by validating the checksum and the signature. When SB is enabled on a system, any attempt to execute an untrusted program will not be allowed. This stops unexpected / unauthorised code from running in the UEFI environment.

![Secure Boot Flow](../assets/secureboot-flow.svg "Secure Boot Flow")

## Concepts

The following concepts are required when working with Secure Boot:

### Unified Extensible Firmware Interface (UEFI)

UEFI firmware is a replacement for the Basic Input/Output System (BIOS) firmware interface. In the Secure Boot context, it has a platform key (PK) and several SB databases that include the signature database (db), revoked signatures database (dbx), and Key Enrollment Key database (KEK).

##### What does UEFI do?

    - Provides a standardized interface between the OS and firmware
    - Enables features and functionalities during the boot process
    - Provides a standard environment for booting an OS and running pre-boot applications

##### How does UEFI compare to BIOS?

UEFI is a modern replacement for the traditional basic input/output system (BIOS) firmware

    - UEFI is compatible with BIOS
    - UEFI is expected to eventually replace BIOS

##### Why was UEFI developed?

The original motivation for UEFI was to address limitations of BIOS, such as 16-bit real mode and 1 MB addressable memory space

##### How is UEFI managed?

The Unified Extended Firmware Interface Forum manages UEFI as an industry-wide standard

### Secure Boot Keys

- **Platform Key (PK)** - The PK is the top-level key in Secure Boot, and it serves a function relative to the KEK similar to that of the KEK to the db and dbx. UEFI Secure Boot supports a single PK, which is generally provided by the motherboard manufacturer. Thus, only the motherboard manufacturer has full control over the computer. An important part of controlling the Secure Boot process yourself is to replace the PK with your own version.

- **Key Exchange Key (KEK)** - The KEK is used to sign keys so that the firmware accepts them as valid when entering them into the database (either the db or the dbx). Without the KEK, the firmware would have no way of knowing whether a new key was valid or was being fed by malware. Thus, in the absence of the KEK, Secure Boot would either be a joke or require that the databases remain static. Since a critical point of Secure Boot is the dbx, a static database would be unworkable. Computers often ship with two KEKs, one from Microsoft and one from the motherboard manufacturer. This enables either party to issue updates.

- **Database Key (db)** - This is the key type that you're most likely to think of with respect to Secure Boot, because it's used to sign or verify the binaries (boot loaders, boot managers, shells, drivers, etc.) that you run. Most computers come with two Microsoft keys installed. Microsoft uses one of these itself and uses the other to sign third-party software, such as Shim. Some computers also come with keys created by the computer manufacturer or other parties. Canonical (the creator of the Ubuntu Linux distribution) arranged for its key to be embedded in some computers' firmwares beginning early in the 2010s, for instance. As this description implies, the db can hold multiple keys-an important fact for some purposes. Note that the db can contain both public keys (which are matched to private keys that can be used to sign multiple binaries) and hashes (which match individual binaries). For the most part, this document focuses on the db as a carrier for keys, but you can add hashes to your db if you like. (The KeyTool program is useful for this purpose.)

- **Forbidden Signature Key (dbx)** - The dbx is a sort of anti-db; it contains keys and hashes that correspond to known malware or otherwise undesirable software. I don't describe setting up the dbx on this page, although you could install keys or hashes to it just as you would to the db. If a binary matches a key or hash that's in both the db and the dbx, the dbx should take precedence. This enables blocking a single binary (via its hash) even if that binary is signed by a key that you don't want to revoke because it's been used to sign lots of legitimate binaries.

- **Machine Owner Key (MOK)** - A MOK is equivalent to a db key; it's used to sign boot loaders and other EFI executables or to store hashes corresponding to individual programs. MOKs are not a standard part of Secure Boot, though; they're used by the Shim and PreLoader programs to store keys and hashes. As such, this page doesn't cover them in any detail.

##### Lockdown Options

It's worth considering precisely how you intend to lock down your computer. Broadly speaking, you have three options:

- **Extreme self-reliance** - You can rely exclusively on your own keys, which means you must sign every program your firmware runs, and probably sign every Linux kernel you boot. This is an extreme solution that's likely to be tedious to maintain; but if you secure your private keys well, it can provide excellent security.

- **Trusting some third parties** - You can add third-party keys to your db, which will enable binaries signed by that party to run without modification. You might do this to simplify maintenance of a distribution such as Fedora, OpenSUSE, or Ubuntu, all of which distribute signed copies of GRUB and of their Linux kernels. Similarly, you might add one or both of Microsoft's public keys if you want to run Windows or third-party programs signed by Microsoft's key. (Note that plug-in cards may have firmware that's been signed by Microsoft's third-party key.) On the other hand, relying on these keys will render your computer at least theoretically vulnerable to attack should their private keys be compromised or should bugs, such as Boot Hole, be discovered in software signed by them. Because GRUB 2 flaws are likely to be handled via Shim's SBAT mechanisms moving forward, launching GRUB 2 without Shim is becoming a bit risky.

- **Hybrid with Shim** - You can take partial or complete control of your Secure Boot keys by using your own PK, KEK, and perhaps db keys, and optionally add Microsoft's db keys as well; but rely on Shim (signed with Microsoft's keys or your own) to add its built-in keys with which to launch Linux. This approach gives you significant control over your computer, while also enabling use of Shim's SBAT extensions, which are described later, in Revoking Keys and Hashes.

The Trusted Platform provides a toolset and framework that supports the _extreme self-reliance_ option, and is the reference architecture for running the Trusted Platform itself.

### Shim

Shim is a small program that acts as a first-stage bootloader, primarily used in conjunction with UEFI Secure Boot, where it verifies the digital signature of the next bootloader (like GRUB) before loading it, ensuring only trusted bootloaders can be executed on the system; essentially acting as a bridge between the UEFI firmware and the main bootloader, verifying its authenticity before launching it.

Key points about Shim:

##### Secure Boot

Shim is crucial for enabling Secure Boot on Linux systems, where the UEFI firmware checks the digital signature of the bootloader before allowing it to run.

##### Verification

When a system boots with Secure Boot enabled, the UEFI firmware first loads and verifies the signature of the "shim" program, which then verifies the signature of the next stage bootloader (like GRUB) before launching it.

##### Trust chain

Shim acts as a "root of trust" by embedding a certificate from a trusted authority (like Microsoft) which allows it to verify the signatures of other boot components.

##### Open-source

Shim is developed by a collaborative effort between different Linux distributions, ensuring a common and well-audited piece of code.

---

## Background: BIOS security

Standards and background reading on BIOS security for a trusted or confidential computing environment.

### NIST Guidelines

1. [BIOS Protection Guidelines](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-147.pdf)

2. [BIOS Protection Guidelines for Servers](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-147b.pdf)

### BIOS Hacks

[BIOS Password Backdoors in Laptops](https://dogber1.blogspot.com/2009/05/table-of-reverse-engineered-bios.html)

[BIOS Password Recovery for Laptops](https://bios-pw.org/)

---

## 9. Related

- [engineering.md](engineering.md) — exported surface, invariants, errors, tests
- [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/ima/`](../ima/) — the runtime half of measured boot
- [`docs/attestation/`](../attestation/) — what consumes the resulting PCRs
- [`docs/daemon/api.md`](../daemon/api.md) — the transport model and the
  canonical QUIC opcode table
- [`docs/vtpm/`](../vtpm/) — Secure Boot key enrollment for guest VMs
- [secure-boot.md](secure-boot.md) — Secure Boot configuration and the hardware
  tests
- [avr-attestation.md](avr-attestation.md) — attestation of trusted-firmware
  devices, `pkg/firmware/avr/attestation`
- [rpi.md](rpi.md) — the Raspberry Pi boot chain: what this repository builds and
  what it does not
