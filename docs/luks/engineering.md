# LUKS Key-Slot Management — Engineering

> **Status: NORMATIVE** · Scope: `pkg/api/daemon/luks_*.go`, `pkg/app/backends/luks*.go`, `sdk/go/services/luks`, `pkg/cli/commands/luks`; §9–§10 cover every go-luks2 call site · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

---

## 1. Exported surface

### Daemon service — `pkg/api/daemon/luks_service.go`

| Symbol | Purpose |
|---|---|
| `LUKSService`, `NewLUKSService(logger, backend, root)` | The service every transport calls. A nil `root` checker means **never root**. |
| `(*LUKSService).SetBackend`, `Backend` | Swap the backend; guarded by an `RWMutex`. |
| `LUKSBackend` | Interface the service delegates to: `Status`, `ListSlots`, `Info`, `EnrollPassphrase`, `EnrollFIDO2`, `EnrollTPM`, `EnrollRecovery`, `RemoveKey`, `TestUnlock`, `ChangePassphrase`. |
| `RootChecker`, `RootCheckerFunc` | `IsRoot() bool`, consulted by mutating operations. |
| `LUKSKeyType` | `""`, `passphrase`, `fido2`, `tpm`, `recovery`. |
| `LUKSKeyslot`, `LUKSStatus`, `LUKSListSlotsResult`, `LUKSInfo` and the `LUKS<Op>Request` / `LUKS<Op>Result` structs | Request and response types. The `LUKS<Op>Request` structs carry snake_case JSON tags, matching the pb field names every SDK transport sends; the result structs carry **no JSON tags**, so their JSON keys are the Go field names. |
| `(*Daemon).SetLUKSBackend`, `SetLUKSRootChecker` (`daemon.go`) | Inject the backend and root checker into the running service. |

### Backend — `pkg/app/backends/luks.go`

| Symbol | Purpose |
|---|---|
| `LUKSBackend`, `NewLUKSBackend(logger, opts...)` | go-luks2 implementation of `daemon.LUKSBackend`. |
| `WithLUKSFIDO2Handler`, `WithLUKSTPMHandler`, `WithDefaultLUKSHandlers`, `WithDefaultLUKSFIDO2Handler` | Handler options; the last builds only the default FIDO2 handler. The default handlers bind the FIDO2 HID enumerator and `/dev/tpmrm0`; failure to build one is logged at debug and leaves it unset. |
| `SetFIDO2Handler`, `SetTPMHandler` | Late handler injection. |
| `LUKSFIDO2Handler`, `LUKSFIDO2EnrollingHandler`, `LUKSTPMHandler` | Handler seams. The enrolling variant writes its salt into the LUKS2 token. |
| `DefaultRootChecker()` | `os.Geteuid() == 0`. |
| `WithPlatformLUKSTPMHandler(device)` | Option `platformd serve` passes: a TPM handler on the platform's TPM device (§6). |
| `WithLUKSLockDir(dir)` | Directory of the per-volume lock files (§5); default `/run/platform/luks-locks`. |

### Staged kernel/UKI upgrade — `pkg/app/backends/luks_upgrade.go`, `pkg/config/luks.go`

| Symbol | Purpose |
|---|---|
| `StagedUpgrade`, `NewStagedUpgrade(releaseSigner, logger, opts...)` | Verifies a staged kernel/UKI image against the release signer and swaps it in (§11). A nil signer is `ErrStagedUpgradeNoSigner`. |
| `NewStagedUpgradeFromConfig(cfg, logger, opts...)` | Builds it from the `luks` config section; no `release-signer-cert` returns `nil, nil` (staged upgrade off). |
| `WithStagedImageVerifier(v)` | Replaces the default Authenticode verifier (`uefi.UKIVerifier`). |
| `(*StagedUpgrade).VerifyStagedImage(path)`, `SwapStagedImage(staged, boot)` | Verify; copy, verify the copy, rename over the boot image. Refusals wrap `ErrStagedImageRejected`. |
| `WithLUKSStagedUpgrade(u)`, `(*LUKSBackend).StagedUpgrade()` | Hand the backend its staged upgrade; nil when off. |
| `config.LUKS{ReleaseSignerCert}`, `(*LUKS).LoadReleaseSigner()` | The `luks.release-signer-cert` setting (a PEM certificate path, `App.LUKSConfig`). An unreadable or non-PEM file is `*config.ErrReleaseSignerCert`. |

### SDK — `sdk/go/services/luks`

| Symbol | Purpose |
|---|---|
| `Service` | The ten operations, transport-neutral. |
| `GRPCClient`, `NewGRPCClient(conn)`, `NewGRPCClientFromClient` | The client. `NewGRPCClientFromClient(c.LUKS())` dispatches over whichever transport `platform.Client` selected. |
| `KeyTypeFromWire`, `KeyslotFromWire`, `Decode<Op>JSON` | Map the daemon's string keyslot type and untagged JSON replies onto the pb types for the QUIC and MCP adapters; an unknown type is `ErrUnknownWireValue`. |
| `KeyType`, `Keyslot`, `<Op>Request` / `<Op>Response` | SDK types. |

### CLI — `pkg/cli/commands/luks`

`NewCommand(getFlags)` builds `platformctl luks` and its ten verbs; see
[cli.md](cli.md).

---

## 2. Invariants

1. **Validation order in `LUKSService`.** Mutating operations check root first,
   then `Device`, then the operation's own fields, then that a backend is set.
   Read-only operations (`Status`, `ListSlots`, `Info`) and `TestUnlock` check
   `Device`, then the backend; they never check root. One check precedes
   root: `EnrollFIDO2` with `require_pin` is refused with
   `ErrLUKSFIDO2PINUnsupported` before anything else.
2. **Field order within an operation:** `EnrollPassphrase` checks the new
   passphrase before the existing one; `EnrollFIDO2` checks the credential ID
   before the existing passphrase; `EnrollTPM` checks the PCR list (each index 0
   to 23, given once, else `ErrLUKSPCRInvalid`; empty is valid) before the
   existing passphrase; `ChangePassphrase` checks the new passphrase
   before the old one; `RemoveKey` requires `confirm`
   (`ErrLUKSConfirmRequired`).
3. **`LUKSService` does not validate slot numbers.** The CLI rejects a slot
   outside `0`–`31` before it sends a request. For any other caller go-luks2
   refuses a slot that is out of range or does not exist, and the refusal
   surfaces as 500 / `Internal`; `TestUnlock` answers `false`.
4. **Every new keyslot passes the FIPS keyslot policy.** `fipsAddKeyOptions` and
   `fipsRecoveryKeyPolicy` (`luks_fips.go`) resolve the KDF and PRF through
   `pkg/fips.ResolveKeyslotPolicy`: on a FIPS host an empty KDF becomes PBKDF2
   with an approved PRF; otherwise go-luks2's defaults apply (argon2id).
   "FIPS" here means `pkg/fips.KeyslotPolicyActive`: the kernel indicator is set
   **or** the Go cryptographic module runs in FIPS 140-3 mode
   (`crypto/fips140.Enabled()`, e.g. `GODEBUG=fips140=only`), which refuses
   Argon2 whatever the kernel says. An explicit KDF or hash that is not approved
   is refused in both cases.
   A recovery keyslot is covered the same way; no hash or iteration time is set
   for it, so its PBKDF2 cost is go-luks2's calibrated default.
   `pkg/arch/luks_keyslot_policy_test.go` fails if a keyslot call bypasses it.
   `ChangePassphrase` keeps the KDF type of the slot, so in FIPS mode
   `checkLUKSRotationKDF` reads the header first and refuses the change with
   `ErrLUKSRotationKDFNotApproved` when the slot's KDF or hash is not approved.
   It fails closed: an unreadable header, a missing slot, a slot with no KDF
   or a PBKDF2 slot that names no hash is refused too.
5. **New slot detection.** After `AddKey`, the backend reports the slot that was
   absent from the pre-call snapshot. If none is found it fails with
   `ErrLUKSNewSlotNotFound`; it never guesses the highest slot, which can name
   a keyslot the enrollment did not write. A failed read of the slot list is
   tried once more; if that fails too, the error says that the new keyslot is
   still on the volume, without a token.
6. **Key-type classification.** A type derived from the slot's token wins over
   the keyslot's own type. Token and keyslot types map as follows:

   | Reported type | Token / keyslot types |
   |---|---|
   | `passphrase` | `luks2`, `passphrase`, `trusted-platform-luks2` |
   | `fido2` | `fido2`, `fido2-manual`, `systemd-fido2` |
   | `tpm` | `tpm`, `tpm2`, `systemd-tpm2` |
   | `recovery` | `recovery`, `systemd-recovery` |

   `EnrollRecovery` writes a keyslot and no token, so a recovery slot enrolled
   here is reported as `passphrase`. `recovery` is reported only for a slot
   that a token of one of the two recovery types names.

7. **Recovery keys are 32 random bytes, formatted dashed**
   (`RecoveryKeyFormatDashed`) and returned once. The backend clears the
   go-luks2 copy after formatting; the formatted string is not wiped. The
   keyslot is keyed with the dashed text itself, so the key is typed, dashes
   included, wherever a passphrase is asked for. A slot enrolled before this
   rule holds the raw key bytes and does not open with the text: enroll a new
   recovery key and remove the old slot.
8. **A failed token write removes the keyslot.** FIDO2 and TPM enrollment write
   the token through `writeEnrollToken`. If the token cannot be written
   (go-luks2 returns `ErrMetadataTooLarge` when the fixed JSON area is
   full) or the handler returned none (`ErrLUKSTokenMissing`), the new keyslot
   is removed with `KillKeyslot` and the enrollment fails with
   `LUKSTokenWriteError`. A keyslot no unlock strategy can find is worse than a
   failed enrollment.
9. **One FIDO2 derivation at a time.** An authenticator answers one touch at a
   time, so the FIDO2 handler (`luks_fido2_handler.go`) runs one HMAC-SECRET
   derivation at a time, for enrollment and unlock together. The turn is given
   back when the SDK's `UnlockWithKey` returns, not when its caller gives up: a
   cancelled request leaves the authenticator waiting for its touch, and the
   next derivation starts only after that call has ended. A caller whose context
   ends while it waits for its turn gets the context's error and has asked for
   no touch. No order is guaranteed among waiting callers. The turn belongs to one
   handler, so it does not order derivations of another process.

---

## 3. Backend operation map

| Operation | go-luks2 call | Notes |
|---|---|---|
| Status | `GetVolumeInfo` | a device with no LUKS2 header is an error, so a reply always has `is_luks` true |
| ListSlots | `ListKeyslots` | type per §2.6 |
| Info | `GetVolumeInfo`, `ListKeyslots` | `SectorSize` defaults to `luks2.DefaultSectorSize`; `KeySize` is the volume key size in bits, a slot's `KeySize` is in bytes; `MetadataJSON` is the parsed header metadata encoded again as JSON, not the raw bytes |
| EnrollPassphrase | `AddKey` | |
| EnrollFIDO2 | `AddKey`, `FindFreeTokenSlot`, `ImportTokenJSON` / `ImportToken` | an enrolling handler imports its own token JSON; otherwise a `fido2-manual` token is written; a failed token write removes the keyslot (§2.8) |
| EnrollTPM | `AddKey`, `FindFreeTokenSlot`, `ImportTokenJSON` | the handler seals under the parent key at persistent handle `handle` (default `0x81000001`), with a PCR policy over `pcrs` in the SHA-256 bank; with no `pcrs` the policy names no PCR, so unlock does not depend on the boot state; no token JSON is `ErrLUKSTokenMissing` and removes the keyslot (§2.8) |
| EnrollRecovery | `GenerateRecoveryKey`, `AddKey` | the keyslot is keyed with the returned text (§2.7); writes no token (§2.6) |
| RemoveKey | `KillKeyslot` | destructive; go-luks2 refuses to remove the last usable keyslot |
| TestUnlock | `ListKeyslots` | **checks only that the slot exists**; no key material is tried |
| ChangePassphrase | `ChangeKey(device, old, new, slot)` | the slot number and KDF type stay; FIPS rule in §2.4 |

---

## 4. Errors

### Service (`pkg/api/daemon/luks_service.go`)

| Error | Message | REST | gRPC |
|---|---|---|---|
| `ErrLUKSNotConfigured` | `luks: backend not configured` | 503 | `Unavailable` |
| `ErrLUKSRootRequired` | `luks: operation requires root privileges` | 403 | `PermissionDenied` |
| `ErrLUKSDeviceRequired` | `luks: device path is required` | 400 | `InvalidArgument` |
| `ErrLUKSPassphraseRequired` | `luks: passphrase is required` | 400 | `InvalidArgument` |
| `ErrLUKSNewPassphraseRequired` | `luks: new passphrase is required` | 400 | `InvalidArgument` |
| `ErrLUKSCredentialIDRequired` | `luks: fido2 credential id is required` | 400 | `InvalidArgument` |
| `ErrLUKSSlotRequired` | `luks: slot index is required` | 400 | `InvalidArgument` |
| `ErrLUKSConfirmRequired` | `luks: remove-key requires confirm` | 400 | `InvalidArgument` |
| `ErrLUKSPCRInvalid` | `luks: tpm pcr index is invalid: <n> …` | 400 | `InvalidArgument` |
| `ErrLUKSFIDO2PINUnsupported` | `luks: fido2 require-pin is refused: …` | 400 | `InvalidArgument` |
| `ErrLUKSMalformedBody` | `luks: malformed request body` | 400 | — (REST only) |
| anything else | — | 500 | `Internal` |

`ErrLUKSSlotRequired` is mapped but never returned.

### Backend (`pkg/app/backends/luks.go`)

`ErrLUKSVolumeNotFound` (`device is not a LUKS2 volume`),
`ErrLUKSFIDO2NotWired`, `ErrLUKSTPMNotWired` (handler not configured),
`ErrLUKSHardwareUnavailable`, `ErrLUKSNewSlotNotFound` (§2.5),
`ErrLUKSRotationKDFNotApproved` (`luks_fips.go`, §2.4),
`ErrLUKSTokenMissing` and `LUKSTokenWriteError{Slot, Err, RollbackErr}` (§2.8).
`LUKSTokenWriteError` unwraps to the write error and, when the keyslot could
not be removed either, to the rollback error; its message then says the keyslot
is still on the volume. `ErrLUKSFIDO2NotWired`, `ErrLUKSTPMNotWired` and
`ErrLUKSHardwareUnavailable` alias the API's sentinels and answer 503 /
`Unavailable`. The others have no dedicated transport mapping, so each
surfaces as 500 / `Internal`.

### SDK and CLI

`sdk/go/services/luks/errors.go`: one `Err<Op>Failed{Cause}` per operation,
each with `Unwrap`, plus `ErrUnknownWireValue` and `ErrWireDecode` for a reply
the wire decoders cannot map.
`pkg/cli/commands/luks/errors.go`: the validation errors listed in
[cli.md](cli.md) §4.

---

## 5. Configuration and persistence

The key-slot operations have no configuration key. The device is a per-request
argument; the CLI falls back to auto-detection ([cli.md](cli.md) §3). The one
key of the `luks` section, `release-signer-cert` (a PEM certificate path, no
default), belongs to the staged upgrade (§11).

The only persistent state is the LUKS2 header itself: keyslots and tokens. The
platform stores nothing about the volume.

Keyslot mutations take a per-volume lock: an in-process lock, then an
exclusive `flock` on a lock file in `/run/platform/luks-locks` (created
`0700`; `WithLUKSLockDir` overrides it). The file is named by the hex SHA-256
of the resolved volume key, so `/dev/disk/by-uuid` aliases share one lock and
two backends in separate processes serialize. The lock file is never the
device itself: go-luks2 flocks the device non-blocking on every call.
`checkLUKSLockDir` refuses a directory that is a symlink, is not owned by the
effective user or is writable by group or others. The files are empty and are
left in place.

---

## 6. Wiring as shipped

`daemon.go` constructs `NewLUKSService(logger, nil, nil)` and registers it on
REST, gRPC (TCP and Unix), QUIC and MCP. `backends.WireSDKBackends`, the path
`platformd serve` and every embedded host (`WireEmbeddedHost`) take, then
calls:

- `SetLUKSBackend(NewLUKSBackend(logger, src.LUKSOptions...,
  WithDefaultLUKSFIDO2Handler()))`: the go-luks2 backend with the sources'
  options, then the default FIDO2 handler unless an option set one; a host
  where it cannot be built logs it at debug and leaves FIDO2 unwired;
- `SetLUKSRootChecker(DefaultRootChecker())`: root is the process's effective
  UID 0.

The consequences on every server transport:

- when platformd runs as root, passphrase, recovery, remove and change
  operations and `status`, `list-slots`, `info` and `test-unlock` reach the
  volume header through go-luks2;
- when it does not, mutating operations return `ErrLUKSRootRequired` before
  the backend is consulted;
- FIDO2 keyslot enrolment reaches the host's FIDO2 key through the default
  handler;
- TPM keyslot enrolment reaches the platform's TPM: `platformd serve` passes
  `WithPlatformLUKSTPMHandler(TPMConfig.Device)` in `LUKSOptions`, a go-xkms
  `TPMSealer` whose opener opens the device `OpenTPM` resolved (a raw
  `/dev/tpmN` maps to `/dev/tpmrmN` when present) for each seal and closes it
  again, so it never shares or holds platformd's own TPM transport. The sealed
  token is the one the initrd TPM strategies unseal at boot, which makes the
  volume unlock unattended. A platform TPM that is not a device under `/dev`
  (a swtpm socket, the simulator) leaves the handler unset, and enrolment
  answers "not wired" as it does on any host whose `LUKSOptions` set no TPM
  handler. `WireSDKBackends` does not use `WithDefaultLUKSHandlers`, whose TPM
  handler always opens `/dev/tpmrm0`.

On the client side, every `platformctl luks` verb reaches the server through
`platform.Client.LUKS()`, so after its local checks it returns the server's
answer above.

The backend is exercised by its loopback tests, the server-side transport
adapters against a stub backend, and the wiring by
`TestWireSDKBackends_WiresLUKS`.

---

## 7. Tests

| Test | Covers |
|---|---|
| `pkg/api/daemon/luks_service_test.go` | validation order, root gate, not-configured paths |
| `pkg/app/backends/luks_fido2_boot_roundtrip_test.go` | a FIDO2 keyslot enrolled through platformd, off the slot the boot configuration numbers, is found from its header token and opened by the initrd `FIDO2Strategy` |
| `pkg/api/daemon/luks_wired_test.go` | the daemon's `SetLUKSBackend` and `SetLUKSRootChecker` reach the service the transports hold: not configured before, the backend's answer after, the injected checker gates mutations, nil leaves the service as it was |
| `pkg/api/daemon/luks_fido2_pin_test.go`, `luks_remove_confirm_test.go` | the `require_pin` refusal; `RemoveKey` without `confirm` |
| `pkg/api/daemon/luks_pcr_refusal_test.go` | a PCR outside 0 to 23 or given twice is refused alike over gRPC, REST, QUIC and MCP; the MCP tool refuses a `pcrs` it cannot read |
| `pkg/api/daemon/luks_grpc_service_test.go` | gRPC adapter and error mapping |
| `pkg/api/daemon/mcp_luks_parity_test.go` | the MCP provider and the gRPC service over one service and an in-memory backend: same answers, and the same code for invalid input, a backend error, non-root and not configured, test-unlock included |
| `pkg/api/mcp/luks_authz_test.go` | each LUKS tool's scope, `tools/call` running the handler only for a caller holding it, test-unlock included |
| `pkg/app/backends/luks_test.go`, `luks_backend_test.go`, `luks_fido2_handler_test.go`, `luks_tpm_handler_test.go`, `luks_tpm_platform_test.go`, `luks_fips_test.go`, `luks_fips_header_test.go` | backend, handlers, FIPS policy on a real header |
| `pkg/app/backends/luks_lock_test.go` | the per-volume lock |
| `pkg/app/backends/luks_upgrade_test.go` | staged image verification and swap, `.tpmpolicy` record I/O |
| `pkg/app/backends/luks_new_slot_test.go` | a failed read of the slot list after `AddKey` is retried, and a slot that cannot be found is reported |
| `pkg/app/backends/luks_token_test.go` | slot detection, token write and rollback (`ErrMetadataTooLarge`, failed rollback), `AddRecoveryKey` slot; file-backed images, no loop device |
| `pkg/app/backends/luks_integration_test.go` | enroll and test against a loopback LUKS2 volume |
| `pkg/installer/mapped_name_test.go`, `pkg/storage/drive/types_test.go` | mapping names `Unlock` would refuse are rejected before the disk is formatted |
| `pkg/installer/release_test.go`, `pkg/boot/commands/closeinstaller_test.go`, `pkg/firstboot/close_mapping_test.go` | mapping close and its `Lock` errors (`ErrMappingBusy`, `ErrVolumeNotUnlocked`) |
| `pkg/arch/luks_keyslot_policy_test.go` | every keyslot call applies the FIPS policy |
| `pkg/cli/commands/luks/luks_test.go` | verb tree and flag declarations |
| `pkg/cli/commands/luks/enroll_recovery_output_test.go` | `--output` stays the format flag of `enroll-recovery` |
| `test/integration/luks/` (`make integration-test-luks`) | CLI, REST, gRPC, QUIC, MCP and Unix adapters; needs `cryptsetup` and root for the loopback volume |

The integration suite runs all ten operations on a loopback LUKS2 volume on
every transport it drives, and each must give a real answer: *not configured*
and *root required* fail it. Only `EnrollFIDO2` and `EnrollTPM` may be refused,
with the typed "not wired" or "hardware unavailable" error and an unchanged
slot list, on a host that has no authenticator or no TPM. Its REST adapter runs
through the SDK REST transport. It has no embedded adapter.

`pkg/api/daemon/luks_rest_sdk_test.go` runs the SDK REST transport against the
daemon's real REST router, backed by an in-memory `LUKSBackend`, for all ten
operations. It checks the request fields the backend receives, the decoded
reply, and that the device-required, not-configured and root-required refusals
reach the caller as the typed SDK error with the same gRPC code and bare
message QUIC and MCP return. It also checks that a malformed body never echoes
the passphrase.

`pkg/api/daemon/luks_embedded_sdk_test.go` drives all ten operations through
the SDK embedded transport over the registry the daemon's embedded host builds.
Each reply and each backend request must match a direct gRPC call on the same
servicer, and so must the device-required and not-configured refusals. A host
with no LUKS service answers `Unimplemented`.

---

## 8. Observability

The backend logs, at debug, when a default FIDO2 or TPM handler cannot be built.
The service and backend emit no other logs or metrics; transport-level request
logging applies.

---

## 9. go-luks2 properties this repository relies on

`go.mod` pins go-luks2 `v0.2.0-alpha` for the whole build, the initrd unlock
strategies included (they reach it through `pkg/storage/luks`). All symbols in
the first column belong to its package `pkg/luks2`.

| go-luks2 symbol | Property | What the platform does |
|---|---|---|
| `Format`, `AddKey`, `ImportToken`, `ImportTokenJSON`, `KillKeyslot`, `ChangeKey` | They own the header format | The platform never reads or writes raw header bytes |
| `ErrMetadataTooLarge` | The JSON area has a fixed size; metadata that does not fit is refused | The backend removes the new keyslot (§2.8). `pkg/installer/fido2_enroll.go` also removes the new keyslot, and the enrollment fails with `FIDO2TokenWriteError`. `pkg/storage/luks/token.go` returns the error |
| `ErrKeyslotsAreaFull` | `AddKey` is bounded by the keyslots area | Every caller returns the error |
| `AddRecoveryKey` | Returns the slot it wrote and keys it with the raw key bytes | Used by `pkg/storage/luks/manager.go`; the backend keys its recovery slot through `AddKey` (§2.7) |
| `Unlock` | Hands the volume key over through the session keyring and fails closed | §10 |
| `ValidateMappingName` | `Unlock` refuses a name device-mapper would mangle | Names are checked before a disk is formatted: installer `Config.Validate` (`ErrInvalidMappedName`) and drive `PartitionConfig.Validate` (`InvalidMappingNameError`; an encrypted partition with no name is `ErrEncryptionMappingNameRequired`) |
| `ErrVolumeAlreadyUnlocked` | `Unlock` of an open mapping name fails | The error is returned |
| `Lock`, `ErrMappingBusy`, `ErrVolumeNotUnlocked` | `Lock` retries a busy mapping for about 3 s, then returns `ErrMappingBusy`; a mapping that is not open is `ErrVolumeNotUnlocked` | `closeInstaller` (`pkg/boot/commands/boot.go`), `closeInstallerMapping` (`pkg/firstboot/strategy.go`) and `closeInstalledLUKS` (`pkg/installer/release.go`) treat `ErrVolumeNotUnlocked` as closed and retry `ErrMappingBusy` |
| `ErrKDFCalibration` | The PBKDF2 iteration count of a new keyslot is calibrated to about 2000 ms, never below the OWASP recommendation; a failed calibration is an error | The platform sets no iteration time of its own, so each PBKDF2 keyslot costs about 2 s to create. `pkg/storage/luks/handler.go` passes on a caller's `PBKDFIterTime` |
| `KillSlot`, `KillKeyslot` | They refuse to remove the last usable keyslot | The refusal is returned |
| FIPS check | Applied when a keyslot is created, not when one is opened | An existing Argon2 keyslot still opens on a kernel in FIPS mode, but not in a process whose Go cryptographic module is in FIPS 140-3 mode, where go-luks2 refuses Argon2; the platform's own policy (§2.4) governs new keyslots |

---

## 10. Kernel keyring requirement

go-luks2's `Unlock` hands the volume key to device-mapper through
the session keyring as a `logon` key and **fails closed**: it never falls back
to passing the key on the dm table. It needs the kernel built with
`CONFIG_KEYS`, and the `add_key`, `keyctl` and `request_key` syscalls allowed.
The names below belong to go-luks2 (package `pkg/luks2`), not to this
repository. A refused keyring is one of `luks2.ErrKeyringBlocked`,
`ErrKeyringUnsupported`, `ErrKeyringQuotaExhausted` or `ErrKeyringFailed`. All
four match `luks2.ErrKeyringUnavailable` and carry a `KeyringUnavailableError`
naming the syscalls. `luks2.CheckKeyringAvailable` is the preflight.

| Where `Unlock` runs | Keyring access |
|---|---|
| Installer, bare metal or VM (root and installer-image unlock) | The host kernel's; no extra setup |
| Installer or firstboot **in a container** | Docker's default seccomp profile blocks the three syscalls, even with `--cap-add SYS_ADMIN`. Run with `--privileged`, `--security-opt seccomp=unconfined`, or a custom profile that allows `add_key`, `keyctl` and `request_key` |
| Initrd (`cmd/platform-initrd`) | The booted kernel's; the image's kernel config must keep `CONFIG_KEYS` |
| Firstboot on the installed system | Same as the initrd |
| Cross-architecture builds under qemu-user | No keyring syscalls: `Unlock` cannot run there; unlock on the target or in a full VM |
| `make integration-test-luks` | The devcontainer must run privileged, or with a seccomp profile allowing the three syscalls |

Every platform caller wraps the `Unlock` error with its cause (`WrappedError`,
`ErrEncryption`, the storage manager's errors), so `errors.Is(err,
luks2.ErrKeyringUnavailable)` holds at the top of each path.

---

## 11. Staged kernel/UKI upgrade

The backend can verify a staged kernel/UKI image and swap it in for the boot
image. No command, API route or background job calls it: `SwapStagedImage` and
the `.tpmpolicy` record functions have no caller outside the tests.

| Part | Behaviour | Where |
|---|---|---|
| Release signer | `platformd serve` builds the `StagedUpgrade` from `luks.release-signer-cert`. With no value it is off. An unreadable certificate is logged as an error and leaves it off; startup goes on | `pkg/config/luks.go`, `NewStagedUpgradeFromConfig`, `platformLUKSOptions` in `pkg/daemon/commands/serve_sdk_backends.go` |
| Verify | Checks the image's Secure Boot (Authenticode) signature against the release signer; a refusal wraps `ErrStagedImageRejected` | `StagedUpgrade.VerifyStagedImage` |
| Swap | Copies the image to a temporary file beside the boot image, verifies that copy, renames it over the boot image and syncs the directory | `StagedUpgrade.SwapStagedImage` |
| `.tpmpolicy` record | Opaque bytes, written to a temporary file, synced and renamed; a new file has mode `0600`, an existing one keeps its mode; an empty record is refused | `ReadTPMPolicyRecord`, `WriteTPMPolicyRecord` in `pkg/app/backends/luks_upgrade.go` |

The swap does not update a TPM policy or re-seal a keyslot. The initrd's
TPM-Upgrade strategy reads `seal-upgrade.*` files that no production path
writes, so it declines; see
[installer architecture, Steady state](../installer/architecture.md#steady-state).
