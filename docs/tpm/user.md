# Physical TPM 2.0 — Using It

> **Status: REFERENCE** · Last verified: 2026-12-27
> Working with a node's real TPM, in the order you do it. Internals are in
> [engineering.md](engineering.md); the transport matrix is in [api.md](api.md).

---

## What this is

Every trust claim the platform makes about a node comes out of that node's
TPM 2.0: its identity, its measured boot state, and any secret sealed to that
state. This page is about the **physical** TPM in the machine.

Two things it is *not*:

- **Virtual TPMs for VMs** are a separate feature — [`docs/vtpm/`](../vtpm/).
- **Deciding whether a set of measurements is acceptable** is attestation —
  [`docs/attestation/`](../attestation/). This feature produces the evidence;
  attestation judges it.

The TPM commands themselves are not implemented by the platform. It drives a
TPM through the trusted-computing stack, exposes it on six transports, and
guarantees one thing above all: **you get the TPM you asked for, or the node
refuses to start.**

---

## Capabilities and default keys

The Trusted Platform Module (TPM) 2.0 integration provides hardware-backed security
operations including key management, attestation, sealing/unsealing, and cryptographic
operations for the go-trusted-platform.

```
┌───────────────────────────────────────────────────────────────────┐
│                        Trusted Platform                           │
│                                                                   │
│  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────────┐ │
│  │   Certificate    │  │    Attestation   │  │     Sealing      │ │
│  │    Authority     │  │      Service     │  │     Service      │ │
│  └────────┬─────────┘  └────────┬─────────┘  └────────┬─────────┘ │
│           │                     │                     │           │
│           └─────────────────────┼─────────────────────┘           │
│                                 │                                 │
│                    ┌────────────┴────────────┐                    │
│                    │      TPM Interface      │                    │
│                    │  (go-xkms TPM2 pkg)     │                    │
│                    └────────────┬────────────┘                    │
│                                 │                                 │
└───────────────────────────────────────────────────────────────────┘
                                  │
                    ┌─────────────┴─────────────┐
                    │    TPM 2.0 Hardware       │
                    │    or Software TPM        │
                    └───────────────────────────┘
```

### TPM Capabilities

| Capability               | Description                                      |
|--------------------------|--------------------------------------------------|
| Key Generation           | RSA and ECDSA key generation in hardware         |
| Key Storage              | Secure persistent storage in TPM NVRAM           |
| Attestation              | Quote generation and verification                |
| Sealing/Unsealing        | Data protection bound to PCR state               |
| Random Number Generation | Hardware-based cryptographic RNG                 |
| PCR Operations           | Read, extend, and policy-based access            |
| NVRAM Storage            | Define, read, write secure storage areas         |
| FIPS Mode                | Reports whether the TPM runs in FIPS mode        |

### Platform Integration

The TPM integrates with the following platform components:

| Component             | TPM Usage                                        |
|-----------------------|--------------------------------------------------|
| Certificate Authority | EK/AK certificates, IDevID issuance              |
| Key Management        | Hardware-backed key storage and operations       |
| LUKS Encryption       | Disk encryption key sealing                      |
| Secure Boot           | PCR-based boot measurement verification          |
| Network Access        | 802.1X device authentication via IDevID          |
| ACME Server           | enroll-01 challenge attestation                  |

### Key Hierarchy

The keys sit in two TPM hierarchies. The handles are the shipped defaults.

```
Endorsement hierarchy
  EK            0x81010001   Endorsement Key
  IAK           0x81010002   Initial Attestation Key
  IDevID        0x81020000   Initial Device ID

Owner hierarchy
  SSRK          0x81000001   Shared Storage Root Key
  Platform SRK  0x81000002   Parent of the platform's application keys
```

### Supported Algorithms

| Algorithm    | Key Sizes/Curves | Use Cases                       |
|--------------|------------------|---------------------------------|
| RSA          | 2048, 3072       | EK, SRK, IAK and IDevID (2048 as shipped), LDevID |
| ECDSA        | P-256, P-384     | LDevID (P-256 by default); EK and SRK when their config names ECC |
| AES          | 128, 256         | Symmetric encryption            |
| SHA          | 256, 384, 512    | PCR banks, hashing              |

### Standards and references

- [Trusted Platform Module 2.0 Library, version 185](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification)
- [TCG TPM 2.0 Provisioning Guidance](https://trustedcomputinggroup.org/wp-content/uploads/TCG-TPM-v2.0-Provisioning-Guidance-Published-v1r1.pdf)
- [TPM 2.0 Keys for Device Identity and Attestation, version 1.1](https://www.trustedcomputinggroup.org/resources/documents/tpm-2-0-keys-for-device-identity-and-attestation)
- [TCG EK Credential Profile for TPM Family 2.0, version 2.7](https://www.trustedcomputinggroup.org/resources/documents/http-trustedcomputinggroup-org-wp-content-uploads-tcg-ek-credential-profile)
- [TCG OID Registry, version 1.00](https://www.trustedcomputinggroup.org/resources/documents/tcg-oid-registry)
- [TCG FIPS 140-3 Guidance for TPM 2.0](https://trustedcomputinggroup.org/wp-content/uploads/TCG-FIPS-140-3-Guidance-for-TPM-2.0-Version-1.0-Revision-1_14Feb24.pdf)
- [TCG CPU-TPM Bus Protection Guidance](https://trustedcomputinggroup.org/wp-content/uploads/TCG_-CPU_-TPM_Bus_Protection_Guidance_Active_Attack_Mitigations-V1-R30_PUB-1.pdf)
- [NIST SP 800-57 Key Management Recommendations](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-57pt1r5.pdf)
- [Linux TPM PCR Registry (UAPI Group)](https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/)
- [OPC UA Device Onboarding](https://reference.opcfoundation.org/Onboarding/v105/docs/5.1)
- [ACME Device Attestation Draft](https://datatracker.ietf.org/doc/html/draft-acme-device-attest-03)
- [TPM 2.0 Software Stack Remote Attestation](https://tpm2-software.github.io/tpm2-tss/getting-started/2019/12/18/Remote-Attestation.html)
- [Remote Attestation with tpm2-tools](https://tpm2-software.github.io/2020/06/12/Remote-Attestation-With-tpm2-tools.html)
- [Disk Encryption with TPM](https://tpm2-software.github.io/2020/04/13/Disk-Encryption.html)
- [TPM Remote Attestation with go-tpm and gRPC](https://github.com/salrashid123/go_tpm_remote_attestation)
- [TPM-based TLS using Attested Keys](https://github.com/salrashid123/tls_ak)
- [TPM Key Concepts](https://ericchiang.github.io/post/tpm-keys/)
- [LUKS TPM2 Integration](https://github.com/salrashid123/tpm2/blob/master/luks/README.md)
- [Vulnerabilities in TPM 2.0 Reference Implementation (Quarkslab)](https://blog.quarkslab.com/vulnerabilities-in-the-tpm-20-reference-implementation-code.html)
- [TPM 2.0 Session and Authorization (Springer)](https://link.springer.com/chapter/10.1007/978-1-4302-6584-9_13)

---

## Prerequisites

1. **A TPM the platform can open.** One of:
   - a hardware character device (`/dev/tpmrm0` is the usual one),
   - a software TPM listening on a Unix socket (path ending `.sock`),
   - the in-process simulator (`tpm.simulator: true`).
2. **Read/write access to the device** for the user running `platformd`.
3. **A `platformd` you can reach**, on `unix`, `grpc`, `rest`, `quic`, `mcp` or
   `embedded`. Only one verb works without it — `tpm clear --force`.

---

## First: which TPM did you actually get?

This is the first question, always, and it has one answer.

```bash
platformctl tpm info
platformctl tpm status
```

`status` gives you the short version: for the EK, SSRK, PlatformSRK, IAK and
IDevID, whether the handle is present and whether a certificate is installed,
plus PCR 23 and whether it has been extended. A row says `absent` only when the
daemon positively reports the object missing; a lookup that failed says
`error`. The IAK row also tells you whether its certificate carries the TCG
`verifiedTPMRestricted` policy — without it the node is provisioned but will
not pass attestation (see `docs/tpm/cli.md` §2).

If something looks wrong, read the daemon's startup log for the line

```
TPM target resolved  target=... device=...
```

**A `target` of `swtpm` or `simulator` means this node's attestation is
software-rooted.** Its quotes will verify perfectly and prove nothing about
hardware. That is fine for development and is not fine in production. If the
node is meant to have a hardware TPM and the log says otherwise, fix the
configuration — the platform will not have silently downgraded, so the mismatch
is yours, in `tpm.device` or `tpm.simulator`.

---

## Configuring the TPM

The `tpm:` block in the platform config:

```yaml
tpm:
  device: /dev/tpmrm0        # or "auto", or /path/to/swtpm.sock
  simulator: false
  hash: SHA-256
  ek:
    handle: 0x81010001
  ssrk:
    handle: 0x81000001
  iak:
    handle: 0x81010002
  idevid:
    handle: 0x81020000
    cert-handle: 0x01C90000   # ignored — see the note below
    model: control-plane
    serial: node-01
  platform-pcr: 23
  platform-pcr-bank: sha256
  golden-pcrs: [7, 9]
  platform-srk:
    srk-handle: 0x81000002
    platform-policy: true
```

Five things people get wrong here:

**`cert-handle` is ignored for both identities.** `idevid.cert-handle`
and `iak.cert-handle` are cleared at startup, and the IAK and IDevID
certificates are kept in the platform certificate store instead of TPM NVRAM.
A warning at boot names the ignored handle. Setting the field does no harm; it
has no effect. The EK certificate is different. When `ek.cert-handle` is set, it
goes to TPM NVRAM if it fits in one NV write, and to the certificate store if it
does not. When `ek.cert-handle` is not set, which is how the platform ships, it
goes to the certificate store.

**`simulator: true` beats `device:` entirely.** The device path is ignored.

**`device: auto` detects, in order, a swtpm socket, then `/dev/tpmrm0`, then
`/dev/tpm0`.** On a machine that has both, `auto` picks the software one. Name
the device explicitly on anything you care about.

**`ssrk.handle` and `platform-srk.srk-handle` are two different keys.** The
Shared SRK (`0x81000001` by default) and the PlatformSRK (`0x81000002`) are not
interchangeable.

**Never put PCR 10 in `golden-pcrs`.** PCR 10 is IMA and changes on every boot.
Include it and every TPM-sealed secret becomes unreachable after the next
reboot.

---

## Provisioning

```bash
platformctl tpm provision
```

That creates the Endorsement Key, the Storage Root Key and the Attestation Key
together. Pass `--owner-password` if the TPM has one. The `--create-*` flags are
accepted but have no effect: all three keys are always created.

Then check what you got:

```bash
platformctl tpm ek info
platformctl tpm srk info
platformctl tpm ek certificate > ek.pem
```

`ek certificate` always prints PEM. It converts before printing because raw DER
contains control bytes that will corrupt a terminal.

---

## Device identity

An IDevID is the device's **birth** identity — permanent, TPM-resident,
certified once. An IAK is the attestation key that signs quotes. An LDevID is a
locally significant **operational** identity layered on top of the IDevID.

The order is: generate the key, produce a CSR, get it signed, install the
certificate.

```bash
platformctl tpm idevid generate
platformctl tpm idevid csr
# ... have the CA issue the certificate ...
platformctl tpm idevid install --cert-file ./node-01-idevid.pem
platformctl tpm idevid certificate
platformctl tpm idevid chain

platformctl tpm iak generate
platformctl tpm iak csr
platformctl tpm iak install --cert-file ./node-01-iak.pem
```

`idevid chain` prints the device's certificate and its issuers up to the root,
with the platform's verdict. `valid` means the chain ends at a root the platform
trusts. `invalid` names the first certificate that fails and why. `incomplete`
names the certificate that is missing: install the IDevID certificate again from
a file that also holds its issuers.

`idevid generate` and `idevid csr` need the TPM's EK certificate, because the CSR
carries it. Without one, `generate` fails before it creates a key. There is no
CLI verb to import an EK certificate: use `POST /api/v1/tpm/ek/certificate` or
the `platform_tpm_ek_import_cert` MCP tool.

The key type and the device's name come from the `tpm.idevid` and `tpm.iak`
configuration. The `--algorithm`, `--overwrite` and subject flags of `generate`
and `csr` have no effect. The CSR is a binary TCG structure, not a PEM file.
The platform normally creates the IAK when it starts; `iak generate` then
answers that the IAK already exists.

Once the IDevID certificate is installed and valid, you can issue an LDevID:

```bash
platformctl tpm idevid ldevid create \
    --common-name node-01.example.com \
    --algorithm ECDSA-P256 \
    --out ./node-01-ldevid.pem
```

That writes the certificate to `./node-01-ldevid.pem` and the CSR to
`./node-01-ldevid.pem.csr`. **Issuance is refused without a currently
valid IDevID certificate.**

**`tpm idevid delete` and `tpm iak delete` are refused.** The key is
TPM-resident and is not evicted; the daemon refuses on every transport with
`FailedPrecondition`, nothing is changed, and the command exits `1` with
"… key delete refused".

---

## Sealing secrets to platform state

```bash
platformctl tpm seal   --cn db-master --data "$SECRET" --pcrs 7,9
platformctl tpm unseal --cn db-master > /run/db-master
```

Four things to know:

**`--data` is a raw string here, not base64.** (`platformctl vtpm seal --data`
*is* base64. The two commands differ.)

**`--pcrs` binds the object to those PCR values.** It unseals only while they
still match. That is the security property, and it is also why an unseal that
worked yesterday fails after a firmware or bootloader update. Sealing to PCRs is
a deliberate fragility.

**`unseal` writes the secret to stdout.** Redirect it. Do not let it sit in a
terminal scrollback or a CI log.

**`--password` and `--parent-password` are secrets on your command line.** A
shell with history will record them. Pass them from the environment.

PCR binding is `--pcrs` (with `--pcr-bank`); there is no separate policy
switch.

---

## NVRAM

```bash
platformctl tpm nvram define --index 0x01800001 --size 256 \
    --attributes AUTHWRITE,AUTHREAD
platformctl tpm nvram write  --index 0x01800001 --data "hello"
platformctl tpm nvram read   --index 0x01800001 --hex
platformctl tpm nvram delete --index 0x01800001
```

An index must be in `0x01000000`–`0x01FFFFFF`. Use `0x01800000`–`0x01BFFFFF`,
the owner's range, for your own data: `0x01000000`–`0x013FFFFF` is for the TPM's
maker, `0x01400000`–`0x017FFFFF` for the platform's maker and
`0x01C00000`–`0x01FFFFFF` for indexes TCG assigns, such as those of EK
certificates (TCG Registry of Reserved TPM 2.0 Handles and Localities, version
1.2, §2.2.2, table 2). The TPM does not enforce the ranges.

Reads and writes larger than 512 bytes are split automatically — you do not
need to know your TPM's NV buffer limit.

---

## Clearing a TPM

There are two clears and they are not the same operation.

```bash
platformctl tpm clear --confirm                 # normal: TPM2_Clear via the daemon
platformctl tpm clear --force --confirm         # UEFI PPI: schedules a clear, then reboots
```

**Without `--confirm`, `clear` does nothing and still exits 0.** It prints a
warning. A script that checks only the exit code will believe the TPM was
cleared. Always pass `--confirm`.

**`--force` is for the case where the normal clear cannot work** — the TPM is in
dictionary-attack lockout, or its hierarchy authorization is unknown because a
previous install owned it. It bypasses the daemon, talks to the device directly
(`--device`, default `/dev/tpm0`), schedules a Physical Presence Interface clear
that firmware services on the next boot, and then reboots the machine
immediately. If the automatic reboot fails, reboot manually — the clear is
already scheduled.

Both are destructive and neither can be undone.

---

## Recovering the event log and PCRs

```bash
platformctl tpm eventlog --format binary
```

The log is the binary TCG event log. `--format binary` prints it as hex. `json`
and `text` (the default) print the raw bytes unchanged; the platform does not
turn the log into JSON or readable text for this command. The gRPC
`GetEventLog` call and `GET /api/v1/tpm/eventlog` also return the parsed
entries.

The event log is what the firmware and bootloader measured. It is the first
thing to read when a quote does not match expectations, because it tells you
*what* was measured, not just that the digest changed.

**Reading physical PCR values is not a CLI verb.** Use `GET /api/v1/tpm/pcrs`,
the gRPC `GetPCRs` call, or the `platform_tpm_pcrs` MCP tool.

---

## Troubleshooting

**Everything returns "TPM service not available" / 503.**
The daemon has no TPM handle. Either it never opened one, or the device went
away. Check `platformctl tpm status` and the daemon's `TPM target resolved` log
line.

**Startup fails with "hardware TPM device … unavailable".**
`tpm.device` names a hardware device that is missing or unreadable. The platform
will not fall back to software. Fix the path, fix the permissions, or change the
configuration deliberately.

**Startup fails with "swtpm socket … unavailable".**
`tpm.device` ends in `.sock` and there is nothing there — usually the swtpm
daemon is not running.

**Startup fails with "exists but is not a TPM character device" or "exists but
is not a unix domain socket".**
The path exists and is the wrong kind of thing: a hardware path pointing at a
socket, or the reverse. The platform type-checks before opening so this reports
as a configuration error rather than an unreadable open failure.

**"no TPM detected".**
`tpm.device` is `auto` or empty and nothing was found. Name the device.

**Operations start failing after a long session, with an out-of-memory-ish
error.**
Transient handles are exhausted. `platformctl tpm flush`.

**An unseal that worked yesterday fails today.**
The PCRs it was sealed to have changed — firmware update, bootloader change,
kernel change. Re-seal against the new state. If it fails only after a *reboot*
and nothing else changed, check whether PCR 10 crept into `golden-pcrs`.

**A quote verifies but attestation still rejects the node.**
Verification and policy are different steps. The quote being signature-valid
says nothing about whether the measurements are acceptable — see
[`docs/attestation/user.md`](../attestation/user.md).

**`platformctl tpm install`, `destroy`, `policy`, `extend`, `enroll` or `xkms`
returns "daemon connection required: operation '…' not yet supported".**
The verb is registered but unwired. It is not a connection problem and starting
the daemon will not help. See [cli.md](cli.md) §6 for what to use instead.

---

## Two things to be aware of

**Device identity takes `idevid:*`, not `tpm:*`.** The TPM operations need
`tpm:*` scopes and the IDevID, IAK and LDevID operations need `idevid:*`, the
same on gRPC, QUIC and MCP — `Clear` and `DeleteEK` need `tpm:delete`,
`DeleteIDevID` needs `idevid:delete`. A `tpm:*` grant does not reach the device
identity — [api.md](api.md) §9.

**The same key has two names depending on transport.** What gRPC and REST call
the AK (`CreateAK`, `/api/v1/tpm/ak`), QUIC and MCP call the IAK
(`SubOpTPM2CreateIAK`, `platform_tpm_iak_create`). If you cannot find a
capability on one transport, look for the other name.

---

## Where to go next

- [cli.md](cli.md) — every verb and flag, including the ones that do nothing
- [api.md](api.md) — every capability on all six transports
- [architecture.md](architecture.md) — why the platform drives a TPM it does not own
- [`docs/vtpm/`](../vtpm/) · [`docs/attestation/`](../attestation/) · [`docs/ca/`](../ca/)
