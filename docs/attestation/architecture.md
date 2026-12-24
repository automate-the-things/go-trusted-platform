# Attestation — Architecture

> **Status: NORMATIVE** · Scope: `pkg/attestation/`, `pkg/ima/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> Feature folder: architecture (this file) · [engineering](engineering.md) ·
> [cli](cli.md) · [api](api.md) · [user](user.md)

---

## The problem

Every other control on the platform reduces to "is this machine what we think it
is". Certificates prove key possession, tokens prove a prior authentication, and
both survive the machine being compromised. Attestation is the only control that
asks the hardware what the software actually is, at the moment of asking.

## The shape chosen

A **three-level chain**:

1. **Host** — measured boot, rooted in the physical TPM and recorded in a host
   manifest.
2. **VM** — attested against its own virtual TPM, bound to an attested host.
3. **Container** — measured before it starts, with the measurement held in a
   platform PCR.

Each level means something only when the level below it verified. The manifest
builder refuses to build without a host attestation (`ErrHostNotAttested`), and
the VM verifier refuses an endorsement certificate that names a host outside its
list of allowed hosts (`ErrHostBindingInvalid`).

Three measurement sources feed the chain: the **TPM event log** (firmware and
bootloader, the early PCRs), **Linux IMA** (files the kernel opened, PCR 10) and
the platform's own **workload measurements** (PCR 14 by default). A workload log
is append-only and is checked by replay: the entries are hashed again from zero
and the result is compared with the PCR. A manifest protects its own content
with a Merkle root (`ErrMerkleRootMismatch`).

The requirement for the container level is the `attestation` row of
[SPEC.md](../SPEC.md). The container measurement log and register described here
are the platform's own (`pkg/compute/container`); see
[workload-attestation.md](workload-attestation.md).

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Agent self-report — the host tells the control plane what it is running** | A compromised host lies. The report must come from hardware the host cannot forge. |
| **A single flat measurement per host, no VM/container levels** | Nodes host multi-tenant workloads. Without per-workload measurement, one tenant's container changing invalidates the host's attestation for everyone, and no workload can be attested on its own. |
| **Reusing the IMA PCR (10) for platform workload measurements** | PCR 10 belongs to the kernel. A platform that extended it would interleave with kernel measurements and make both logs unverifiable. A separate workload PCR keeps the two logs independent. |
| **Overwriting a workload measurement when a workload restarts** | A PCR cannot be overwritten, and a log that could be would not be evidence. The log is append-only. |
| **Verifying quotes without a freshness bound** | A signature-valid quote replayed later proves only what the machine looked like once. The nonce stops replay; the report's time-to-live bounds staleness. |

## Component boundaries

| Piece | Package | Owner |
|---|---|---|
| Service façade and events | `pkg/attestation/service` | this repo |
| Report cache, collector, reporting service | `pkg/attestation/reporting` | this repo |
| Which callers a node lets in | `pkg/attestation/calleradmission` | this repo |
| Quote bound to the TLS connection | `pkg/attestation/channelbind`, `pkg/attestation/hostquote` | this repo |
| Device verdicts and the observers they reach | `pkg/attestation/verdict`, `pkg/attestation/deviceverdict` | this repo |
| Manifest build / sign / verify | `pkg/attestation/manifest` | this repo |
| Manifest and event persistence | `pkg/attestation/store` | this repo |
| VM attestation | `pkg/attestation/vm` | this repo |
| Workload chain library — no daemon path uses it | `pkg/attestation/workload` | this repo |
| Push library — no daemon path uses it | `pkg/attestation/push` | this repo |
| Container measurement and attestation | `pkg/compute/container` — [compute](../compute/architecture.md) | this repo |
| IMA log reading and PCR 10 verification | `pkg/ima` — [ima](../ima/architecture.md) | this repo |
| Virtual TPM | `pkg/vtpm` — [vtpm](../vtpm/architecture.md) | this repo |
| Physical TPM operations | [tpm](../tpm/architecture.md) | go-xkms, through the go-quicbaas SDK |
| Peer quote verification | `xkms.NewPeerAttestationVerifier` | go-xkms, through the go-quicbaas SDK |
| Certificates, CA and key management | the go-quicbaas SDK | **not this repo** |

## Data flow — a node's quote

1. The caller opens a mutually authenticated TLS connection to the node and
   sends a fresh **nonce**.
2. The node decides whether this caller may ask (caller admission).
3. The node derives the **channel binding** of the connection and quotes
   SHA-256(nonce ‖ binding) over the requested PCRs with its attestation key.
4. The caller derives the same binding from its own end and checks that the
   quote carries it.
5. The verifier checks the attestation key's certificate chain, the quote
   signature, the nonce and binding, the PCR digest, and every PCR against the
   baseline in the device's profile.
6. The verdict is recorded, sent to the verdict observers and published on the
   device verdict feed ([engineering.md](engineering.md) §9).

A failure at any step denies. There is no partial result. No step evaluates an
OPA policy: the platform's OPA engine decides container admission and network
access, not attestation evidence.

## Trust boundaries

1. **Attesting node → verifier.** Crossed by the quote. Everything on the node
   side is untrusted until the quote verifies.
2. **Platform → TPM.** The TPM is the root of trust. The software TPM in
   `pkg/attestation/workload` (`SoftwareTPM`) serves tests and **is not a trust
   root**.
3. **Manifest store.** Stored manifests are evidence. A changed manifest no
   longer matches its Merkle root.
4. **Caller → node.** A node's quote endpoint is a signing service for its
   attestation key. Caller admission decides who may use it.

## What this feature deliberately does not do

- **It does not issue certificates or manage keys.** Those come from the stack
  through the go-quicbaas SDK.
- **It does not decide token authorization.** A caller also needs the
  permissions in [api.md](api.md); they are decided by the
  [IAM feature](../iam/architecture.md).
- **It does not measure what the kernel already measures.** IMA owns PCR 10; the
  platform reads and verifies that log.
- **It does not give every operation a CLI verb.** [cli.md](cli.md) §6 lists the
  operations that have none.

## The attestation reporting service (design of record)

Without a reporting service, every consumer that wants to know whether a node is
healthy must ask that node's TPM. A TPM is slow and serial, and a node whose
quote endpoint answers everybody can be exhausted by anybody. The reporting
service collects each node's evidence on a schedule, verifies it, and serves the
**result with its age**.

### Shape

```
 consumers                  reporting server                     nodes
 ─────────                  ────────────────                     ─────
 CLI, SDK, web  ──read──▶  Reader ──▶ Cache
                                        ▲
                                        │ verdict
                refresh ──▶ queue ──▶ Collector ──nonce, mTLS──▶ caller admission
                                        │                              │
                                        ▼                              ▼
                                    Verifier ◀──bound quote────────── TPM
```

- `Reader` serves reports from the cache. `Cache` holds results and no way to
  obtain new ones. `Collector` is the only holder of a `QuoteSource`.
- The collector runs inside `platformd` on the node where
  `attestation.reporting.enabled` is true. It is not a separate program.

### The invariant: a request never reaches a TPM

**No inbound request for a report may cause a TPM quote.** Report requests read
the cache. This stops repeated requests from exhausting a device's TPM, and it is
structural: neither method of `Reader` takes a context, and nothing reachable
from it can quote (`TestInvariant_ReaderCannotReachADevice`).

An operator **may** ask for fresh evidence. A refresh puts the device in the
collector's queue. Concurrent collections of one device become one collection.
The request returns when the work is queued, not when it is done.

### Mutual attestation, and why it is the detection mechanism

A node answers quote requests only for callers it admits, and the collector
accepts evidence only from the node it dialled. Both ends prove identity in the
TLS handshake, and the quote is bound to that handshake. A compromised node that
relays the challenge to a healthy node gets back a quote bound to the wrong
connection, and the collector refuses it
(`TestCollectHost_RelayedQuoteIsRejected`).

The two directions are not equal:

- **The collector checks the node's measured state** — that is the product.
- **The node checks the collector's certificate only.** It takes the control
  plane's identity on that certificate and does not check the control plane's
  measured state.

The `any-attested` caller strategy also requires a current passing report about
the caller. Only a node that runs the reporting service has such reports; on any
other node the strategy refuses with `attestation-gate-unavailable`.

Which PCRs are quoted is `attestation.reporting.collector.pcrs`. When it is
empty, the node quotes its default set: 0–7 and 14.

### Device identity

A device is identified by its attestation key. The key's certificate, issued at
enrollment, chains to the platform CA and carries the TCG
`tcg-cap-verifiedTPMRestricted` policy (2.23.133.11.1.3), which states that the
issuer verified the key is a restricted key in a TPM. The restricted-key template
is in the go-xkms module, `pkg/tpm2/tpm.go`; `go.mod` pins the version.

A registry record without that certificate cannot be verified: the device is
denied, not quarantined. An operator can record the certificate without
re-enrolling the device ([device API](../device/api.md)). A bare public key on
the record is never a trust anchor.

A certificate name derived from an endorsement key must match the endorsement
key the device enrolled with.

### Baselines: trust on first use, held in the device profile

A **baseline** is the PCR values a healthy device must report. It lives in the
device profile, together with the source it came from.

- A profile without a baseline takes the first quote that passes every other
  check. The source is recorded as TOFU, a warning is logged, and a
  `pcr_baseline_captured` event is written. Every verdict carries the baseline
  source, so a consumer can tell trust on first use from a stronger source.
- `signed` is the other source value the platform reads. No part of the platform
  writes it, and a baseline is not replaced when a device's software changes
  legitimately.
- The baseline is readable on every transport and writable on none. A profile
  update keeps the stored baseline.

### Root-of-trust tier

The platform does not record whether a device's root of trust is hardware or
software. [SPEC.md](../SPEC.md) holds that requirement (the DICE root type).

### Failure: deny service, then quarantine — and what must NOT trigger it

A failed node is denied at every surface that reads its report, and is moved to
a restricted SDN zone.

**"No evidence" is not "failed attestation".** An unreachable node, a collector
error, a missing certificate, a missing profile or a network fault must **never**
quarantine anything, and expired evidence never quarantines. Only a failed
cryptographic check does: a bad signature or certificate, a nonce or binding
mismatch, or a PCR that differs from a *known* baseline. Reporting absence of
evidence as evidence of compromise would take a healthy node off the network.

| Verdict | Effect |
|---|---|
| Cryptographic failure | One is enough. The device state becomes `quarantined` with the failure as its reason, its port moves to the zone whose lifecycle role is `quarantine`, and the prior state, zone and port class are recorded. No such zone is `ErrNoQuarantineZone`. |
| Any other failure | Recorded and reported. No network change. |
| Pass, device quarantined | The prior port class or zone is restored, and the state returns to what it was. With neither recorded the device stays quarantined (`ErrNoRestoreTarget`). |
| Pass, any other state | Recorded. |

An already suspended device stays suspended. An operator can suspend and
re-admit a device by hand. Quarantine needs SDN enabled with a bridge configured,
and a device that SDN has activated on a port; for any other device the observer
logs the failure and changes nothing. See
[SDN architecture](../sdn/architecture.md).

### Who may challenge a node — a strategy, not a rule

Every node decides who may make its TPM sign.
`attestation.reporting.callers.strategy` selects how:

| Strategy | Admits |
|---|---|
| `reporting-servers` (default) | A caller whose certificate names one of the reporting servers. With no list configured, the server is the host of `acme.client.directory`. |
| `allowlist` | A caller whose certificate carries a listed name. |
| `any-attested` | A caller whose own report is passing and current. |

All three first verify the caller's certificate chain. The anchor is the first of
these that exists: the caller CA file, the heartbeat CA file, the platform
anchor. A configured file that cannot be read is an error. A certificate's names are its
DNS names, or its common name when it has none.

A refusal names one reason and is written to the event log. An empty list admits
nobody. The reasons, status codes and events are in
[engineering.md](engineering.md); `platformctl attestation callers` shows the
policy a node applies.

### The collector

The collector reads the device registry and collects from every device that has
an attestation certificate or key and is neither revoked nor suspended.

| Step | Behavior |
|---|---|
| Schedule | All devices at start, then every `interval` (15 minutes by default). |
| Refresh | A queue of 64. When it is full, a warning is logged and the schedule covers the device. When the collector is not running, the refresh fails (`ErrCollectorStopped`). |
| Identity | The webservice certificate named by `collector.identity`, else the primary webservice's. |
| Request | `POST /api/v1/attestation/host` with a fresh 32-byte nonce, over a new connection for each quote. |
| Node name | The profile's TLS server name, else the device's name in the internal zone. A device with neither is `ErrNoDialableAddress`. |
| Node certificate | Verified against `collector.ca-file`, else the platform anchor. Verification cannot be turned off, and redirects are refused. |
| Clock | The node's clock state is read beside the quote. It is absent from the report when the read fails. |
| Failure | The previous report stays, with its original time. |

**Address candidates**, tried in order: loopback, for the control plane's own
device only; the addresses platform DNS holds for the device's name; the last
address the device sent an authenticated heartbeat from. The report records which
source was used. An address is only a place to dial: the certificate name decides
whether the node is the right one.

A report is `fresh` until `ttl` passes (twice the interval by default). A stale
report is still served, marked stale.

A node that uses its own CA is not reachable for collection until the collector
trusts that CA: the node's webservice certificate must chain to the collector's
anchor and carry the device's name.

### The control plane is a device in its own registry

The machine that verifies everybody else is attested the same way. At each start
with reporting enabled, `platformd` registers its own machine as a device through
the same registration call that enrollment uses, keyed by the product serial. It
records the attestation certificate and, when they are available, the endorsement
certificate, the initial device identity and the event log.

- The collector reaches it over loopback, past the same caller admission and the
  same verifier. There is no self-report path and no loopback exemption
  (`TestControlPlaneAsDevice_EndToEnd`).
- An attestation certificate without the restricted-key policy is not recorded.
  The certificate already on the record stays, and a warning is logged.
  `platformctl device attest-cert record <id> --reissue` repairs the record.
- A failure to register is logged and does not stop the daemon.

A control plane that verifies itself proves its state to nobody else. The value
is that its report exists, with the same fields and the same age as any other.

### Transports

The operations are in [api.md](api.md) with their address on each transport. One
service implementation answers gRPC, the Unix socket, daemon QUIC, REST and MCP,
so a rule enforced in the service holds on all of them.

### Backend wiring

`platformd` has two run paths, with and without webservices. Both call
`wireAttestationOnConfig` (`pkg/daemon/commands/attestation_init.go`), so the
attestation service does not depend on which one runs.

| Condition | Result |
|---|---|
| Shared storage present | Manifests and events are stored in the platform database. |
| No shared storage | Manifests and events are stored in files. |
| No store | Calls answer `FailedPrecondition`: "attestation service backend is not configured". |
| No TPM | Manifests can be read, verified and deleted. A quote answers `ErrTPMSessionNotConfigured`. |

Building a manifest, and collecting VM or container evidence through the
attestation service, answer `ErrTPMSessionNotConfigured` on every node.

### Quote production

A node signs quotes with its **attestation key**, the restricted key TCG assigns
to attestation. It quotes the nonce bound to the connection the request arrived
on and refuses a request whose connection carries no binding: a Unix socket, an
embedded caller, plain HTTP. Before it answers, the node checks that the PCR
values it reports hash to the digest its TPM signed. The binding rules are
[engineering.md](engineering.md) §3, invariants 10 and 11.

### The residual limit, stated plainly

None of this detects a compromise that changes no measured state and occurs
after the last quote. Channel binding ties a quote to a single connection, and
the refresh interval bounds the time between quotes. Attestation cannot close the
rest. A consumer must show a verdict **and** the age of its evidence, and must
not imply continuous proof.

### Device quote verification

`DeviceQuoteVerifier` (`pkg/api/daemon/device_quote_verifier.go`) is the only
code that decides whether a device's quote passes. The collector and the device
API on every transport share it.

It verifies with `xkms.NewPeerAttestationVerifier`, against the platform root and
intermediate certificates:

| Check | On failure |
|---|---|
| Evidence has a quote, signature, nonce and PCR values | `ErrInvalidAttestationEvidence` |
| The device exists | `ErrDeviceNotFound` |
| The platform CA, the device's attestation certificate, a profile and a usable baseline are available | Denied. Absence, never quarantine. |
| The attestation certificate chains to the platform CA and carries the restricted-key policy | Cryptographic failure |
| The signature, nonce, channel binding and PCR digest match | Cryptographic failure |
| The quoted PCR selection matches the baseline's | Denied. Absence, never quarantine. |
| Every PCR value equals the baseline | Cryptographic failure |

- **Profile.** A profile bound to the device's endorsement-key serial wins;
  otherwise the match rules on serial and model decide. A failed profile lookup
  is `ErrDeviceProfileLookupFailed` and records no verdict; it is never treated
  as "no profile".
- **Channel binding.** The collector's verifier requires it. On the device API it
  is not evaluated, because the verifier did not make the connection.
- **First quote.** A profile without a baseline captures one only after every
  other check has passed.
- **Deadline.** A request past its deadline is refused before a baseline is
  captured.

The result states each check separately (`signature_valid`, `nonce_valid`,
`pcrs_valid`, `ak_certificate_verified`), the baseline's source and time, whether
this quote captured it, and `cryptographic_failure`, the one field that may lead
to quarantine.

## Container attestation

The container orchestrator measures a container's image and launch configuration
before the container runs, and refuses to start one it cannot measure. What is
measured, what is not, and how the log is replayed are in
[workload-attestation.md](workload-attestation.md).

A container's evidence is only as good as its host. Before it accepts a
container, the fleet attestor quotes the host and compares it with the baseline
in the host's own device profile:

- It attests only the host it runs on, and only when that device is activated or
  attested.
- It never captures a baseline. The profile must already have one.
- A request may add PCRs to the comparison but may not change a baseline value
  (`ErrFleetBaselineConflict`).
- A host that differs from its baseline is recorded as a cryptographic failure
  and quarantined, and the container is refused (`ErrFleetHostDrift`). A mismatch
  on a PCR the request added refuses the container only
  (`ErrFleetPCRPolicyMismatch`).
- A pass is not recorded as a device verdict and does not lift a quarantine.

It needs a TPM, a container runtime, the embedded go-quicbaas server and the
node's own device record, which exists when `attestation.reporting.enabled` is
true.

## Related Documentation

- [Engineering contract](engineering.md)
- [Command line](cli.md) and [API](api.md)
- [User guide](user.md)
- [Workload measurement reference](workload-attestation.md)
- [TPM architecture](../tpm/architecture.md) and [PCR reference](../tpm/engineering.md#pcr-assignments)
- [Attestation bundle for auditors](../attestation-api/architecture.md) — a requirement
- [Platform anchor](../trust/architecture.md#21-platform-anchor)
- [CA architecture](../ca/architecture.md)
- [Security architecture](../security/architecture.md)
- [Container orchestrator](../compute/container-orchestrator.md)
