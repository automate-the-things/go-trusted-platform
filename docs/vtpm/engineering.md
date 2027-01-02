# Virtual TPM — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/vtpm/`, `pkg/swtpm/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md).

---

## 1. Package layout

`pkg/vtpm/` — the platform-facing feature:

| File | Holds |
|---|---|
| `service.go` | The service façade |
| `types.go`, `config.go` | Types and configuration |
| `generator.go` | Bundle generation — EK, SRK, Secure Boot enrollment |
| `archive.go` | Bundle export and import |
| `nvram.go` | NVRAM handling |
| `target.go`, `tpm_provider.go` | **TPM target resolution** — which TPM a caller actually gets |
| `vm_attestor_device.go`, `vm_attestor_errors.go` | The device a VM attestor talks to |
| `errors.go` | Typed errors |

`pkg/swtpm/` — the swtpm process wrapper: `swtpm.go`, `types.go`, `errors.go`.

## 2. The two nouns: template and bundle

They are not the same thing and the API keeps them separate throughout.

- A **template** is a specification with the NVRAM and Secure Boot keys its
  clones share. `CreateTemplate`, `GetTemplate`,
  `ListTemplates`, `DeleteTemplate`, `CloneTemplate`.
- A **bundle** is an instantiated vTPM — its state, its NVRAM, its socket.
  `CreateBundle`, `GetBundle`, `ListBundles`, `DeleteBundle`, plus the runtime
  verbs.

`CloneTemplate` produces a bundle from a template: it copies the NVRAM and the
Secure Boot keys and manufactures a new TPM. Errors are separate per noun
(`ErrTemplateNotFound` / `ErrBundleNotFound`), which is the fastest way to tell
which one you got wrong. `ErrInvalidTemplateID` refuses a template id that is
not a single path element, and `ErrBundleAlreadyExists` an import whose bundle
id is taken.

The CLI reflects this: `platformctl vtpm template ...` for templates,
`platformctl vtpm <verb>` for bundles.

## 3. TPM target resolution — the part that will confuse you

`target.go` and `tpm_provider.go` decide **which TPM an operation reaches**: a
hardware TPM character device, an swtpm Unix socket, or nothing. The error set
is unusually specific because each failure means something different:

| Error | Means |
|---|---|
| `ErrNilResolvedTarget` | Resolution produced nothing — a wiring bug |
| `ErrUnknownTPMTarget` | The configured target name is not one the resolver knows |
| `ErrNoTPMDetected` | Nothing found at all |
| `ErrHardwareTPMUnavailable` | A hardware TPM was expected and is not usable |
| `ErrSwtpmSocketUnavailable` | The swtpm socket is not there — usually the daemon is not running |
| `ErrNotCharDevice` | The configured hardware path exists but is not a character device |
| `ErrNotUnixSocket` | The configured socket path exists but is not a socket |
| `ErrTPMDeviceOpenFailed` | Found and could not be opened — permissions, or in use |
| `ErrNilTPMConfig` | No TPM configuration at all |

`ErrNotCharDevice` arrives wrapped in `ErrHardwareTPMUnavailable`, and
`ErrNotUnixSocket` in `ErrSwtpmSocketUnavailable`; use `errors.As`.
A **bundle** never goes through target resolution: the vTPM service talks to the
swtpm it started.

**`ErrNotCharDevice` and `ErrNotUnixSocket` exist because pointing a hardware
path at a socket (or the reverse) is a common configuration mistake** that would
otherwise surface as an unreadable open error. The type-check happens first.

## 4. Bundle generation

`Service.CreateBundle` (`service.go`) builds a bundle; `generator.go` calls it
for a device profile. The failures are individually named: `ErrEKGenerationFailed`,
`ErrEKCertInjectionFailed`, `ErrSecureBootKeyGenFailed`,
`ErrSecureBootEnrollmentFailed`, `ErrGenerationFailed`,
`ErrSWTPMOperationFailed`.

`swtpm.NewSWTPM` needs both `swtpm` and `swtpm_setup` on `PATH`; without them a
create, clone or start fails.

**EK certificate injection is a distinct step from EK generation.** With a
CA configured, a failed injection fails the create or the clone. With no CA the
bundle is created without a certificate, and it gets its EK on the first start.

**The certificate is written in `TPM_PT_NV_BUFFER_MAX` chunks.** TPM2_NV_Write
and TPM2_NV_Read move at most `TPM_PT_NV_BUFFER_MAX` bytes per command (TPM 2.0
Part 3 §31.7, §31.13); swtpm reports 1024 and answers a larger write with
`TPM_RC_SIZE`, and an EK certificate is usually larger. `EKCertInjector` reads
the property from the TPM and writes at increasing offsets, on the transport the
provisioning step already holds — swtpm serves one client at a time. The
platform-hierarchy index carries the TCG EK Credential Profile attributes.
`ErrNVBufferMaxUnavailable` names a TPM that does not report the property.

Secure Boot enrollment happens at bundle generation — the enrolled keys are part
of the bundle's initial NVRAM, not something applied later to a running
instance. The PK, KEK and DB certificates are each self-signed.

## 5. Other errors

`ErrVTPMNotFound`, `ErrVTPMAlreadyExists`, `ErrProfileNotAssociated`,
`ErrProfileAssignmentFailed`, `ErrMissingHostname`, `ErrInvalidManifest`,
`ErrChecksumMismatch`, `ErrBundleUnreadable`, `ErrArchiveOperationFailed`.

**A pre-assigned bundle needs a hostname.** `CreateBundle` without one is
`ErrInvalidConfig` naming the field `Hostname`; `CloneTemplate` without one is
`ErrMissingHostname`. The hostname must be a DNS name: at most 253 bytes, in
labels of 1 to 63 letters, digits and hyphens.

`ErrProfileNotAssociated` / `ErrProfileAssignmentFailed` connect vTPM bundles to
device profiles ([`docs/device/`](../device/)). `GeneratorService` keeps the
profile → bundle index in memory and the manifest does not record the profile,
so the binding lasts as long as the daemon that made it.

**One creation runs for a profile at a time.** A `GenerateForProfile` call that
comes while another one creates the vTPM of the same profile waits for it and
returns the same vTPM. The wait ends when the context of the waiting call does,
and calls for other profiles do not wait. If the creation fails, a waiting call
creates the vTPM itself. A call that comes after the creation has ended gets
`ErrVTPMAlreadyExists`.

**A failed assignment leaves no bundle.** When the profile cannot take the EK
identity, `GenerateForProfile` removes the new bundle and returns
`ErrProfileAssignmentFailed`. If the removal fails too, the error holds both
causes and the bundle stays in the store.

## 6. Invariants

1. **A bundle is a filesystem artefact with three paths.** `GetBundlePath`,
   `GetTPMSocketPath` and `GetNVRAMPath` are separate RPCs because they are
   three different things: bundle directory, TPM socket, NVRAM store.
2. **The swtpm daemon has a lifecycle independent of the bundle.**
   `StartVTPM`, `StopVTPM`, `IsVTPMRunning`. A bundle can exist and not be
   running; quote, seal, unseal, PCR read and extend, and stop on a stopped
   bundle fail with `ErrVTPMNotRunning` (`FailedPrecondition`, REST 409).
3. **Export and import are streaming.** `ExportBundle` is a server stream and
   `ImportBundle` a client stream — a bundle carries NVRAM and state and does
   not fit a unary message.
4. **`ValidateBundle` is separate from `GetBundle`.** Fetching a bundle does not
   check it; validation is an explicit operation. It compares the files with the
   checksums taken at creation, so a bundle that has run can fail with
   `ErrChecksumMismatch`. A cloned bundle has no checksums to compare.
   `ValidationFault` separates that answer from a validation that could not run:
   `ErrBundleNotFound`, or `ErrBundleUnreadable` for any other cause.
5. **A pre-assigned bundle is bound to a hostname.** See §5.
6. **The TPM state is not encrypted.** The service creates the directories with
   mode 0700 and the manifest with 0600; that is the only protection at rest.

## 7. Configuration

The TPM target is not a `vtpm:` key. `ResolveTPMTarget` (`target.go`) reads
the platform `tpm:` section (`App.TPMConfig`, `pkg/app/app.go`), the one
decision point for which TPM an operation reaches:

| `tpm:` setting | Target |
|---|---|
| `simulator: true` | the simulator; `device` is ignored |
| `device: auto` or empty | detected: swtpm socket first, then `/dev/tpmrm0`, then `/dev/tpm0` |
| `device: <path>.sock` | swtpm; the socket must exist |
| `device: /dev/...` | hardware; the character device must exist |

An explicit setting never falls back: a hardware path that is not usable is
`ErrHardwareTPMUnavailable`, a socket that is not there is
`ErrSwtpmSocketUnavailable`, and the type mismatches are the errors in §3.

### The `vtpm:` section

`Config` (`pkg/vtpm/config.go`) is the `vtpm:` section of the platformd
configuration (`App.VTPMConfig` in `pkg/app/app.go`). Without the section every
key has its default. No environment variable overrides these keys.

| Key | Type | Default | Read by |
|---|---|---|---|
| `base-dir` | string | `/var/lib/trusted-platform/vtpm` | `Config.BundlesDir`, `Config.TemplatesDir`; `NewService` creates `bundles/` and `templates/` under it with mode 0700 |
| `ovmf-vars` | string | `/usr/share/OVMF/OVMF_VARS_4M.fd` | `Service.buildBundle` copies it into each bundle; `Service.setupSecureBoot` enrolls the keys |
| `ovmf-code` | string | `/usr/share/OVMF/OVMF_CODE_4M.fd` | `Config.Validate` and `Config.OVMFAvailable` only |
| `ovmf-code-secure` | string | `/usr/share/OVMF/OVMF_CODE_4M.secboot.fd` | not read by the vTPM service |
| `pcr-banks` | list of string | `[sha256]` | swtpm set-up in `Service.buildBundle` and `Service.CloneTemplate`; `sha1`, `sha256`, `sha384` or `sha512` |
| `secure-boot-keys-dir` | string | none | `Config.Validate` only; no keys are read from it |
| `secure-boot-key-size` | int | `2048` | `Service.setupSecureBoot` (RSA bits) |
| `secure-boot-valid-years` | int | `10` | `Service.setupSecureBoot` |
| `secure-boot-common-name` | string | `Trusted Platform` | `Service.setupSecureBoot` |
| `secure-boot-organization` | string | `Trusted Platform` | `Service.setupSecureBoot` |
| `ek-algorithm` | string | `RSA` | `Service.CreateBundle`, when the request names none; `RSA` (2048) or `ECC` (P-256) |
| `debug` | bool | `false` | the swtpm configuration and the Secure Boot enroller |

The firmware a VM boots comes from the compute service's own OVMF settings
(`pkg/compute/config.go`), not from `ovmf-code` or `ovmf-code-secure`.

`NewService` fills empty keys with `Config.ApplyDefaults` and then runs
`Config.Validate`, which refuses:

- a PCR bank other than the four above;
- a `secure-boot-key-size` below 2048;
- an `ek-algorithm` other than `RSA` or `ECC` in capitals (a request may use
  any letter case);
- a `secure-boot-keys-dir` that does not exist.

It does not check that the OVMF files exist: a missing `ovmf-vars` fails the
first create. When the service cannot be built, `platformd` logs a warning,
starts without it, and vTPM operations fail.

## 8. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/vtpm/*_test.go`, `pkg/swtpm/*_test.go` | Target resolution, bundle generation, archive round-trip, EK certificate injection over a socket, swtpm daemon lifecycle |
| Integration | `test/integration/vtpm/` | Real swtpm processes |

`make test` runs both packages through `TEST_UNIT_PKGS` on a host with no swtpm
and no QEMU. The `pkg/swtpm` tests put a stand-in `swtpm` on `PATH`; the
`pkg/vtpm` EK certificate tests serve the in-memory TPM simulator on a unix
socket, so `InjectCertificate`, `ReadCertificate` and `VerifyCertificate` run
end to end. `test/integration/vtpm/` keeps what needs the real binaries:
`swtpm_setup` accepting several PCR banks, the daemon creating its socket,
EK certificate persistence across a restart, and the QEMU paths.

## 9. Observability

`IsVTPMRunning` is the liveness check. Bundle paths are the debugging entry
point: if a quote fails, confirm the socket path exists and is a socket before
looking at anything else. swtpm writes its log to `swtpm.log` beside the socket.

**Sealed data and unseal results must not be logged.** `SealVTPM` and
`UnsealVTPM` carry secrets by definition.

## swtpm process wrapper

`pkg/swtpm` runs one `swtpm` process per TPM. Socket path limits, file
permissions and symlink refusal are in
[compute engineering](../compute/engineering.md#swtpm-integration).

| Behaviour | Detail |
|-----------|--------|
| Socket mode | `Config.QEMUMode` true opens a control socket (`--ctrl`) for QEMU; false opens a command socket (`--server`) for a TPM client such as go-tpm |
| Defaults | `SocketPath` is `{StateDir}/swtpm.sock`, `PCRBanks` is `sha256`, `LogLevel` is 20; a nil logger means the default logger |
| `Initialize(ctx)` | Runs `swtpm_setup` in a private directory (mode 0700) beside the state directory. A failure's error carries what `swtpm_setup` and `swtpm` logged, from a log file in the system temporary directory that is removed afterwards. `IsInitialized()` looks for `tpm2-00.permall` |
| `Start(ctx)` | Runs swtpm in the foreground, in its own process group. The process outlives the start context: end it with `Stop` |
| `WaitForSocket(timeout)` | Sets the socket file to mode 0600 and waits until swtpm listens on it, while the process is alive. It reads the listening state from the kernel and does not connect, because swtpm serves one client |
| `SendStartup()` | Sends `TPM2_Startup`; a TPM that is already initialized is not an error. It needs a command socket |
| `Stop()` | Sends SIGTERM, then kills the process after 5 seconds, and cleans up. `ErrNotRunning` means that nothing is left to do |
| `StopExisting(stateDir)` | Stops a leftover swtpm that uses the state directory, matched by command line (`pkill -f`) |

swtpm can end by itself: QEMU tells its TPM emulator to shut down when it
quits. `IsRunning` is false from then on, but the clean-up is still to be done.
`Stop` does it and returns no error, and so does the next `Start`. Call `Stop`
whatever `IsRunning` says.

The typed errors are in `pkg/swtpm/errors.go`.

## 10. Related

- [architecture.md](architecture.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/attestation/`](../attestation/) — what consumes a vTPM quote
- [`docs/compute/`](../compute/) — `compute create` provisions one for each VM unless `--tpm=false`
- [`docs/tpm/`](../tpm/) — the physical TPM surface
- [`docs/device/`](../device/) — device profiles a bundle is generated for
