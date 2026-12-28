# Linux IMA — Architecture

> **Status: NORMATIVE** · Scope: `pkg/ima/`, plus the IMA provisioning path in `pkg/installer/` and `pkg/iso/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. The problem

Secure Boot ends the moment the kernel starts. It proves *what booted*; it says
nothing about the binary a process executed forty minutes later, or the
configuration file something rewrote in between. On a platform whose whole
premise is "this node can prove what it is", that is a gap wide enough to drive
a rootkit through.

The Linux Integrity Measurement Architecture closes it in the kernel: on file
access — execute, mmap-for-execute, module load, kernel image load — the kernel
hashes the file, appends an entry to an append-only log, and extends **PCR 10**
with that entry. The log tells you *what* was measured; PCR 10, because a TPM
PCR can only be extended and never set, tells you the log was not edited after
the fact.

The platform's job is threefold, and only the first two are in this feature's
scope:

1. **Turn IMA on correctly** — kernel parameters, a policy, the tooling to load
   it. The parameters travel inside the boot image, so on a node with Secure
   Boot enabled they cannot be changed without re-signing.
2. **Read and verify** the resulting log and PCR from userspace.
3. Feed the result into remote attestation. That is
   [`docs/attestation/`](../attestation/), and today it does **not** consume this
   feature — see §8.

## 2. The shape chosen

Two halves that do not talk to each other:

| Half | Where | What it does |
|---|---|---|
| **Provisioning** | `pkg/installer` (`types.go`, `installer.go`, `alpine.go`), `pkg/iso/prefetch.go` | At install time: adds `ima-evm-utils`, `keyutils`, `attr`; writes `/etc/ima/ima-policy`, `/etc/ima/ima.conf` and the `/etc/local.d/ima.start` boot script; adds TPM drivers and IMA binaries to the initramfs; appends `ima=on`, `ima_policy=`, `ima_hash=`, and optionally `ima_audit=1`, `ima_appraise=`, `evm=fix` to the kernel command line **inside the UKI** |
| **Read and verify** | `pkg/ima` | At runtime: parses `ascii_runtime_measurements` and `policy` from securityfs, replays the log into an expected PCR 10, reads the actual PCR 10 from TPM sysfs, and compares |

The split is deliberate. Provisioning happens once, as root, on a machine being
installed. Reading happens repeatedly, on a running machine, and needs nothing
but read access to two pseudo-filesystems — no TPM library, no privileged
handle, no daemon.

**`pkg/ima` is a pure reader.** It never writes `/sys/kernel/security/ima/policy`
and never extends a PCR. Everything it produces is derived from files the kernel
publishes.

### The key placement decision

Reading a PCR through `/sys/class/tpm/tpm0/pcr-<bank>/<index>` instead of
through a TPM 2.0 command session is what keeps this package free of any TPM
dependency, any device handle, and any lock contention with the platform's own
TPM user. The cost is that a sysfs PCR read is **not** an attested value — it is
what the kernel says the PCR is. Producing a signed quote over PCR 10 is
[`docs/attestation/`](../attestation/)'s job, and it is a different trust
statement (see §6).

## 3. Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Read PCR 10 through a TPM 2.0 session** | Would drag a TPM transport, a device handle and a resource-manager dependency into a package whose only job is parsing text. It would also contend with the platform's own TPM user. sysfs gives the same number with no coupling — and when a *signed* value is needed, the attestation feature's quote path is the right instrument, not this one. |
| **Parse `binary_runtime_measurements` instead of the ASCII log** | The binary log is the canonical, per-bank-correct form, but parsing it means implementing the TCG event-log template formats. The ASCII log is one line per event and trivially parseable. The price is real and is stated in §7: the ASCII log carries one template digest, so a per-bank replay cannot be reconstructed from it. Reading the binary log is **PLANNED**. |
| **Fail parsing on the first malformed line** | A measurement log on a running system can be truncated mid-write, and IMA templates evolve. `ParseEventLog` counts malformed lines into `EventLog.ParseErrors` and continues, so one bad line does not hide ten thousand good ones. A caller that wants strictness checks `ParseErrors`. |
| **Treat a file missing from the allowlist as a violation** | An allowlist built from one boot will never cover the next boot's full measurement set. Defaulting "not in the allowlist" to *fail* would make the verifier useless the first time anyone used it. The verifier only fails a file that is in the allowlist with a different hash. The consequence — `UnexpectedFiles` is never populated — is listed in [engineering.md](engineering.md) §2.5. |
| **Write the IMA policy from the running platform daemon** | The policy is what decides what gets measured. No platform service writes it at runtime. The policy ships in `/etc/ima/ima-policy` and is loaded by a boot script; the kernel parameters that select the built-in policy live inside the UKI. |
| **Expose IMA over the platform's transports** | Not rejected — **not built**. `pkg/ima` has no service, no CLI verb and no route. See §8, and [api.md](api.md). |
| **A dedicated IMA config section at the top level of the platform config** | IMA is an operating-system property, configured where the rest of the OS is: `os.ima.*` in the installer config (`installer.OSConfig.IMA`). There is no top-level `ima:` key. |

## 4. Component boundaries

| Piece | Package / path | Owner |
|---|---|---|
| IMA event-log reading and parsing; policy reading and parsing; statistics | `pkg/ima/reader.go`, `types.go` | this repo |
| Measurement verification, allowlists, PCR 10 replay | `pkg/ima/verifier.go` | this repo |
| PCR 10 read from TPM sysfs, bank discovery | `pkg/ima/tpm_integration.go` | this repo |
| IMA configuration schema and defaults | `pkg/installer/types.go` (`IMAConfig`, `DefaultIMAMonitorPaths`) — [`docs/installer/`](../installer/) | this repo, separate feature |
| Kernel command-line parameters, inside the UKI | `pkg/installer/installer.go` — [`docs/firmware/`](../firmware/) for how the UKI is signed | this repo, separate feature |
| Policy generation, package installation, boot script, dracut wiring | `pkg/installer/alpine.go` | this repo, separate feature |
| ISO package staging | `pkg/iso/prefetch.go` (`PreFetchConfig.IMAEnabled`, `PreFetchConfig.IMAAuditEnabled`; `pkg/iso/customize.go` sets `IMAEnabled: false`) | this repo, separate feature |
| **The measurement itself** | the Linux kernel's IMA subsystem | **not this repo, not any repo we own** |
| **The TPM** | hardware, or swtpm — reached here only through sysfs | **not this repo** |
| **Quoting PCR 10 and evaluating it against policy** | `pkg/attestation/` — [`docs/attestation/`](../attestation/) | this repo, separate feature (**not wired to this one today** — §8) |
| **What signs the boot image that carries the IMA parameters** | `pkg/uefi`, `pkg/authenticode` — [`docs/firmware/`](../firmware/) | this repo, adjacent feature |

`pkg/ima` imports **nothing** from this repository — only the Go standard
library. Its one importer is the VPN agent's posture report
(`pkg/vpn/agent/posture.go`), which reports `GetStatus()`'s `Available`,
`Enabled` and `PolicyLoaded` plus a SHA-256 digest of the ASCII log to the
gateway. No attestation, CLI or API path calls it; see §8.

## 5. Data flow

### 5.1 Install time — turning IMA on

```
os.ima.enabled: true
        │
        ├─▶ packages: ima-evm-utils, keyutils, attr
        │              (+ audit, audit-openrc when audit-enabled)
        │
        ├─▶ /etc/ima/ima-policy      generated from os.ima.policy
        ├─▶ /etc/ima/ima.conf        a plain-text record of the settings
        ├─▶ /etc/local.d/ima.start   loads the policy at boot, loads the
        │                            public key into the .ima keyring
        │
        ├─▶ dracut: add_drivers tpm tpm_tis tpm_crb
        │           (aarch64 adds tpm_tis_spi spi-gpio spi-bitbang spi-bcm2835)
        │           install_items /usr/bin/evmctl /usr/bin/keyctl
        │           install_items /etc/ima/ima-policy
        │
        └─▶ kernel cmdline, EMBEDDED IN THE UKI:
              ima=on
              ima_policy=<tcb|appraise_tcb|secure_boot|critical_data>
              ima_hash=<sha256|sha1|sha512>
              ima_audit=1              (when audit-enabled)
              ima_appraise=<log|enforce|fix>   (when set and not "off")
              evm=fix                  (when evm: true)
```

The last arrow is the one that matters for trust. Those parameters are inside
the UKI, and when Secure Boot is enabled the installer Authenticode-signs the
UKI with the Secure Boot DB key ([`docs/firmware/`](../firmware/)). On such a
node, turning IMA off, or downgrading `ima_appraise=enforce` to `log`, means
producing a different boot image and getting it signed.

### 5.2 Boot time — the kernel does the work

```
kernel boots with ima=on ima_policy=tcb
        │
        ├─▶ built-in policy active immediately
        │
   /etc/local.d/ima.start
        ├─▶ cat /etc/ima/ima-policy > /sys/kernel/security/ima/policy
        └─▶ keyctl padd asymmetric "" %:.ima < /etc/ima/ima-public-key.pem
        │
        ▼
   every matching file access:
        hash the file ──▶ append a line to ascii_runtime_measurements
                     └──▶ extend PCR 10 with the template hash
```

### 5.3 Runtime — reading and verifying

```
/sys/kernel/security/ima/ascii_runtime_measurements
        │  Reader.ReadEventLog / ParseEventLog / ParseEvent
        ▼
   *EventLog { Events, TotalCount, UniqueFiles, ParseErrors }
        │
        ├──▶ Reader.GetStatistics        → per-algorithm, per-template counts, top paths
        ├──▶ Verifier.VerifyEventLog     → allowlist comparison
        └──▶ Verifier.ComputePCR10(log, bank)
                     │  pcr = 0…0 ; for each PCR-10 event: pcr = H(pcr || TemplateHash)
                     ▼
             expected PCR 10 ──┐
                               ├── Verifier.VerifyPCR10AgainstTPM → match / ErrPCRMismatch
   /sys/class/tpm/tpm0/pcr-<bank>/10 ──┘
        │  Verifier.ReadPCR10FromTPM
```

Nothing here is persisted. Every call re-reads the kernel's files. There is no
store, no cache, no schema and therefore no migration rules.

## 6. Trust boundaries

**IMA policy and PCR 10 are the trust boundary for everything that happens
after the kernel starts** — the exact counterpart to the Secure Boot key
hierarchy, which is the boundary for everything before it
([`docs/firmware/architecture.md`](../firmware/architecture.md) §6). Stated
precisely:

1. **The policy defines the claim.** A measurement log proves that the files
   IMA was *told* to measure had certain hashes. It proves nothing about files
   the policy excluded. `ima_policy=secure_boot` measures only kexec images and
   modules; `ima_policy=tcb` measures every executable and library. Two nodes
   with identical PCR 10 values and different policies are not making the same
   statement. **A verifier that does not know the policy cannot interpret the
   PCR.**
2. **The boot image protects the policy selection.** The kernel parameters that
   select the built-in policy live inside the UKI, which is signed when Secure
   Boot is enabled. `/etc/ima/ima-policy`, the custom policy the boot script
   loads on top, is an ordinary file on the root filesystem (mode `0644`).
3. **PCR 10 is append-only and resets at reboot.** Extension is
   `PCR = H(PCR || measurement)` — a value can never be lowered or set. That is
   what makes the log tamper-evident: editing the log does not change the PCR,
   and the mismatch is the detection. It also means PCR 10 is different on every
   boot, in file-access order.
4. **Never seal to PCR 10.** Sealing a LUKS key to PCR 10 produces a key that
   unseals only if the machine re-measures the exact same files in the exact
   same order — which it will not. The
   installer seals to PCRs 7 and 11 by default (`DefaultSealPCRs`,
   `pkg/installer/types.go`). PCR 10 is for attestation, and for post-boot application secrets sealed after measurement
   has settled.
5. **A sysfs PCR read is not attestation.** `ReadPCR10FromTPM` returns what the
   kernel reports. On a compromised kernel that number is whatever the attacker
   wants. Verifying the log against sysfs PCR 10 is a **local self-check** — it
   detects log tampering by an unprivileged process, not a compromised kernel.
   A statement a *remote* party can rely on requires a TPM quote signed by an
   attestation key: [`docs/attestation/`](../attestation/).
6. **Appraisal is enforcement; measurement is not.** With
   `ima_appraise=enforce`, a file whose signature does not verify is **not
   executed** — that is a runtime control, and it is the only setting here that
   can stop an attack rather than record it. `log` records and permits; `off`
   does neither. Moving a fleet to `enforce` before every binary is signed
   bricks userspace, which is why the installer adds no
   `ima_appraise=` parameter unless you set a mode. `off` only leaves the
   parameter out: the `appraise_tcb` policy still carries appraisal rules, and
   the kernel's own default mode applies to them.
7. **The `.ima` keyring is the appraisal trust root.** `ima_appraise` verifies
   `security.ima` xattr signatures against keys loaded into the kernel `.ima`
   keyring. Anything that can add a key to that keyring can authorise any
   binary. The boot script loads `/etc/ima/ima-public-key.pem` when that file
   exists.
8. **EVM protects the metadata.** Without EVM, an attacker who can write
   extended attributes can move a valid `security.ima` signature onto a
   different file. `evm: true` adds an HMAC or signature over the file's
   metadata. The platform sets `evm=fix` when enabled — a *provisioning* mode
   that writes missing EVM values, not an enforcing one.
9. **Allowlist provenance.** `BuildAllowlistFromLog` builds the expected-hash
   set from a log — which means it trusts whatever was running when it was
   built. An allowlist built on a compromised machine attests the compromise.
   Build allowlists from a known-good reference, in a controlled environment.

## 7. Known limits of the PCR 10 replay

Read this before acting on a mismatch.

`ComputePCR10(log, hashAlg)` extends `event.TemplateHash` **exactly as parsed
from the ASCII log**, using the hash function named by `hashAlg`. It does not
recompute a per-bank template digest, because the ASCII log does not carry the
inputs needed to do so.

On a TPM 2.0 with multiple PCR banks, the kernel extends each bank with a
template hash computed in **that bank's** algorithm. The ASCII log publishes one
template digest. So a replay reconciles with a bank only when the log's template
digest is in that bank's algorithm; against any other bank the comparison
produces `ErrPCRMismatch` for a reason that has nothing to do with tampering.

Read a mismatch as "inconclusive until you have checked bank and algorithm",
not as "compromised". Reconstructing a per-bank replay needs
`binary_runtime_measurements` — **PLANNED**, §3.

Two further limits, both consequences of the ASCII format:

- **The ASCII log has no timestamps.** `Event.Timestamp` is never populated, so
  `DetectMeasurementGaps` always returns nil.
- **The ASCII log has no UID or action field.** `Event.UID` and
  `Event.EventType` are never populated, so `Statistics.FilesByAction` is always
  empty.

## 8. What this feature deliberately does not do

- **It does not measure anything.** The Linux kernel does. This is a reader.
- **It does not load, write or modify the IMA policy at runtime.** The install
  path writes the policy file; the boot script loads it.
- **It does not extend PCRs.** It replays what the log implies and compares.
- **It does not produce a TPM quote or evaluate attestation policy.**
  [`docs/attestation/`](../attestation/) does.
- **It does not verify IMA file signatures.** `VerifySignature` checks that a
  signature is present and at least nine bytes long, then returns nil. Parsing
  the IMA signature header and verifying it against a public key is **PLANNED**
  — the method name promises more than it does today.
- **It does not verify template hashes.** `verifyTemplateHash` checks only that
  the digest length is one of SHA-1/256/384/512. Recomputing the template hash
  requires implementing each template's serialisation. **PLANNED.**
- **It has no CLI surface.** No `platformctl ima` command group exists.
- **It has no API surface on any network transport.** Not REST, not gRPC, not
  Unix, not QUIC, not MCP, and no `ServiceRegistry` field. Go code calls
  `pkg/ima` directly. See [api.md](api.md).
- **It is not wired into attestation.** `pkg/attestation/manifest` has no IMA
  field, and the only importer of `pkg/ima` is the VPN posture report. The
  library is complete and tested; the attestation integration is **PLANNED**.
- **It does not support the binary measurement log.** `EventPaths.BinaryRuntime`
  names the path; nothing reads it. **PLANNED.**

## 9. Configuration facts to know

- **The key is `os.ima.*`** — `installer.OSConfig.IMA`, an `*IMAConfig` under
  the installer config's `os:` block.
- **There is no default list of monitored paths.**
  `installer.DefaultIMAMonitorPaths()` has no caller outside its test. The
  generated policy holds the rules of the selected policy type plus one rule per
  entry of `os.ima.monitor-paths`.
- **A `monitor-paths` entry becomes one rule.** `generateIMAPolicy`
  (`pkg/installer/alpine.go`) writes, before the `dont_measure` rules,
  `measure func=FILE_CHECK mask=MAY_READ uid=0 pcr=10 obj_type=<path>`. The
  kernel reads `obj_type` as a security module label, not as a file path.
- **The boot script runs from the OpenRC `local` service.** The entry
  `{name: "local", runlevel: "default"}` in `openRCServices`, which
  `EnableServices` reads (`pkg/installer/alpine.go`), adds it to the default
  runlevel, so `/etc/local.d/ima.start` runs at boot.
- **Several exported fields are never set.** [engineering.md](engineering.md)
  §2.5 lists them; use `Reader.ReadViolations()` for the violation count.

## 10. Related

- [engineering.md](engineering.md) — exported surface, invariants, errors, tests
- [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/firmware/architecture.md`](../firmware/architecture.md) — Secure Boot,
  the UKI that carries the IMA kernel parameters, and module signing
- [`docs/attestation/`](../attestation/) — quotes and policy evaluation, the
  consumer this feature is built for and not yet wired to
- [`docs/installer/`](../installer/) — where `os.ima.*` is consumed
- [`docs/daemon/api.md`](../daemon/api.md) — the transport model this feature
  is absent from
