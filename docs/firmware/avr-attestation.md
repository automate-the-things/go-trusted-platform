# AVR Attestation Provider

> **Status: REFERENCE** · Last verified: 2026-10-26
> The AVR attestation provider in `pkg/firmware/avr/attestation`.

The platform-side attestation provider for trusted-firmware AVR devices. It
collects device-signed evidence, parses it, and appraises it against a policy,
using the same vendor-neutral contract the BMC attestation subsystem defines
(`pkg/bmc/attestation`).

## Goals

- Implement `bmcattestation.AttestationProvider` for an AVR device reached
  over a serial link, so a microcontroller and a server BMC appraise through
  one set of types.
- Relay device-signed evidence **verbatim**, so a compromised gateway cannot
  lie about what a device measured.
- Carry tenancy from the first record.
- Land trusted-firmware's reproducible `FWHash` in `Policy.Reference`, the
  golden-build comparison.

## Non-goals

- **Not** DICE verification. Decoding the UCCS claims set, verifying a DICE
  chain and checking the `eat_nonce` claim belong to go-xkms
  (`pkg/attestation/dice`), reached through the go-quicbaas SDK re-export
  `xkms.DICEVerify` (`sdk/go/xkms`, go-quicbaas v0.14.0-alpha and later; the
  pinned v0.12.0-alpha does not carry it). This package does not reimplement them and does not pretend to have run
  them.
- **Not** enrolment, the device registry, gateway wiring, or CLI surface.
  Those are separate work; see [Following work](#following-work).

## The two flows

The device answers two different questions and they take different challenges.
The widths are different on purpose and merging them is a wire break, so each
command refuses the other's width **before a frame is built** — a device handed
a truncated challenge cannot tell it was truncated.

| Method | Challenge | Wire | Evidence | Question |
|---|---|---|---|---|
| `Dump` | `tfw.AttestNonceLen` (16) | `ATTEST` | 164-byte signed frame | Is this device reporting *now*? |
| `AttestCert` | `tfw.AliasNonceLen` (32) | `ATTEST_CERT` | DICE alias certificate (DER) | Is this key on *this* device? |

`AttestCert` is not on the shared provider interface. It lives on
`CertAttester`, a one-method interface this package declares, because a BMC has
no enrolment ceremony and widening the shared contract for one backend would
leave every other backend with a method it must refuse.

## The evidence frame

`include/tfw/protocol.h` in trusted-firmware defines it:

```
[Version:1][Nonce:16][DeviceID:16][FWHash:32][BootCount:4]
[UptimeMs:4][AlgID:1][Signature:64][Reserved:26]
```

`UptimeMs` is **not a timestamp**. No part in this family has an RTC. It is
recorded as the attribute `uptime_millis`, named so it cannot be read as a
time, and nothing compares it against a clock.

## Synthetic PCR mapping

DICE has no PCRs and this device performs no extend operation, so
`Measurement.PCRBank` carries **raw measurements at synthetic indices in this
package's namespace**. They are not TPM PCRs and must never be compared with
one.

| Index | Constant | Contents |
|---|---|---|
| 0 | `PCRBootloader` | tfw-boot's measurement of its own boot section. **Reserved and absent.** |
| 1 | `PCRApplication` | `FWHash` — SHA-256 over the application flash, taken by tfw-boot before it jumps. The reproducible golden-build value. |

Index 0 is reserved rather than populated because **the wire does not carry a
measurement of the bootloader**. tfw-boot measures the *application*; it is
itself anchored out of band, by the public-key hash pinned in reserved EEPROM
(`docs/secure-boot/architecture.md` in trusted-firmware), and the device does
not report that hash in signed evidence. Reserving the index means that the day
tfw-boot does report its own measurement, nothing below has to renumber.

An absent index is **absent from the map**, never zero-filled. A verifier must
be able to tell "the device did not report this" from "the device reported
thirty-two zero bytes" — and an all-zero `FWHash` is exactly what an
unprovisioned device sends, deliberately, so that it can be seen for what it
is.

## Contract mapping

| Contract member | AVR meaning |
|---|---|
| `Vendor` | `"trusted-firmware"`. Not registered with the BMC dispatcher: an AVR part has no manufacturer string to sniff, so routing is the caller's decision from the transport. |
| `Dump` | `ATTEST`, 16-byte nonce. |
| `List` / `Download` / `Delete` | `ErrAttestationUnsupported`, terminal. The device regenerates evidence per nonce and caches none — which is also why both attestation commands page. |
| `GetInfo` | **The single parse point.** Nothing else in the package reads `Evidence.Raw`; `Compare` and `Verify` both come through here. |
| `Compare` | Golden-build comparison over frame version, device id, algorithm id and `PCRApplication`. |
| `Policy.Reference` | The golden build's evidence frame. |
| `Policy.MaxAgeSeconds` | **Required and positive.** See below. |
| `Verifier` | `NewVerifier(provider)`. |

### Freshness and the relay stamp

`Evidence.CreatedAt` is stamped by **this gateway** when it relays, from
`Config.Clock`. `Measurement.CreatedAt` stays zero, because the contract
documents it as the vendor-side generation time and the device generated none.

`Policy.MaxAgeSeconds` ages the gateway stamp and nothing else. The contract
treats zero as "disable the age check"; **this backend refuses zero**, with
`ErrPolicyMaxAgeUnset`. A stale posture reading as a good one is the failure
this subsystem exists to prevent, and a caller who wants a loose bound must
state one an auditor can see rather than leave a field at its zero value.
Unstamped evidence fails the `relay_stamp` rule; a future stamp fails it too.

### Where verification stops

`RequireNonceEcho` **fails** on alias-certificate evidence. The challenge is
inside `tcg-dice-UCCS-evidence`, this package does not decode CWT claims, and
reporting a check it had not performed would be worse than refusing. The
failure reason names go-xkms as the component that does perform it.

`TrustedIssuers` is a **name** check on the leaf's issuer. Building and
verifying a DICE chain is go-xkms `dice.Verify`'s job; a name match narrows which
certificates are worth forwarding and claims nothing more.

### Verbatim relay

`Evidence.Raw` is exactly the bytes the device sent. Every parsed view copies
out of it rather than aliasing it, so a caller cannot reach back through a
`Measurement` and change what a device is recorded as having said. A
compromised gateway may lie about *which* devices exist; it must not be able to
lie about what a given device measured.

### Tenancy

A provider is bound to one tenant at construction, validated with
`tenant.TenantPath`, so this package and the tenant key space agree on what a
legal identifier is. Every record carries it in
`Evidence.Metadata["tenant_id"]` (`TenantOf` reads it). Evidence from another
tenant — or with no tenant — is **refused** by `GetInfo`, `Compare` and
`Verify` with `ErrTenantMismatch`. A refusal, not a failed appraisal score:
cross-tenant evidence is never scored.

## What did not fit

Reuse of `pkg/bmc/attestation` exposed five misfits. They are recorded rather
than worked around.

1. **The contract lives under `pkg/bmc`.** Nothing in `Evidence`,
   `Measurement`, `Policy`, `CompareResult`, `Verifier` or the error set is
   BMC-specific, but a microcontroller provider now imports a BMC package to
   reach them. The contract wants lifting to `pkg/attestation`, with
   `pkg/bmc/attestation` keeping the dispatcher, the BMC `Vendor` constants
   and the vendor backends.
2. **`Vendor` and `DetectVendor` are closed to BMC manufacturers.** `Vendor`
   is an open string type, so `"trusted-firmware"` is legal, but
   `DetectVendor` can never return it and `NewProvider` routes from a Redfish
   manufacturer string. This backend is therefore not registered.
3. **`Target` describes a network BMC** — address, port, username, password.
   An AVR device is an `io.ReadWriter` with no credentials, so this package
   declares its own `Config`.
4. **The `Action` set has no enrolment verb**, because a BMC has no enrolment
   ceremony. `ActionAttestCert` extends it.
5. **`Evidence` has no typed tenant field**, so the binding rides in
   `Metadata`. When the device registry lands, a typed `TenantID` on the
   contract's `Evidence` would be better than a map key.

One thing trusted-firmware's Go SDK does not yet provide: **a parser for the
evidence frame.** `Device.Attest` returns 164 opaque bytes, so every consumer
must know the offsets. They are duplicated in `evidence.go`, marked as such,
and should be deleted when the SDK grows a `ParseEvidence`. The lengths and
both nonce widths already come from the SDK, so the constants a consumer must
not guess at are not guessed at.

## Constructing the device

`New` takes an already-built `*tfw.Device` from
`github.com/jeremyhahn/trusted-firmware/sdk/go` (package `tfw`, pinned at
`sdk/go/v0.3.0-alpha`); the caller owns the link. `tfw.New` waits up to
`tfw.DefaultBootWait` (2 s) for the firmware's BOOT event before it
returns, so the first frame lands on a running application and not in the
bootloader's window after a DTR auto-reset. An adapter that never resets the
board simply pays that bound.

- A device running `tfw-boot` built with `BOOT_MEASURE=atecc608a` measures the
  application through the secure element and can outrun the default. Pass
  `tfw.WithBootWait` sized to the flashed image.
- `tfw.WithBootWait(0)` disables the wait for a link known never to
  reset the board, such as the in-memory link used by this package's tests.
- The SDK speaks wire protocol 2.x and refuses a device reporting 1.x in
  `CAPS`, so `New` fails with `ErrAttestationFailed` (`CAPS`) against a board
  still running firmware from before the trusted-firmware rename. Reflash it;
  the evidence frame itself is unchanged (version 1, 164 bytes).

## Testing without hardware

There is no device and CI has none. The SDK speaks over an `io.ReadWriter`, so
the seam is a **fake link driving the real codec**: every byte a test sends is
framed by the SDK's own `EncodeResponse` and every byte the provider sends is
parsed by the SDK's own `Decode`. Mocking the SDK's methods would replace the
one thing worth exercising — a reply's layout, a status code's meaning, the
width a command needs — with this package's own opinion of it, and the tests
would pass for a device that does not exist. The shape follows
trusted-firmware's `cannedLink` and go-xkms's `pkg/backend/avr` harness.

```
make test-avr-attestation
make coverage-avr-attestation
make bench-avr-attestation
```

## Physical-board enrollment run (trusted-firmware#7)

trusted-firmware#7 runs a real board through ACME `device-attest-01`; #1095
asks where the ACME endpoint and the control plane run for that recorded run.
This section is the answer. **No bench lane can run it yet**: the documented
command waits on the upstream pieces listed under [Status](#status).

### Where

platformd on the bench host that holds the board's serial port serves both
the ACME endpoint (the REST route group, `pkg/webservice/v1/router/acme.go`,
[../ca/api.md §3](../ca/api.md)) and the control plane, over loopback. The
board is reached in process on that host through the go-quicbaas SDK, which
composes trusted-firmware's `xkms` adapter into go-xkms as a hardware crypto
backend; the platform imports no trusted-firmware module for the run. No
gateway relay is on the path: a bench run needs no network path to the
board.

`make integration-test-acme` runs platformd in the devcontainer and drives
`platformctl acme`, but it has no serial port and does not list
`device-attest-01`, so it is not this run.

### Owner

- **#1095** owns the endpoint configuration, the make target, the run
  record, the `notSecure` admission setting, the enrolment driver
  (`AttestCert` into `device-attest-01`), `finalizeOrder` with the CSR the
  device builds, and the device registry. #698, #774 and #1699, which earlier
  held the driver, the CSR finalize and the registry, are closed NOT_PLANNED
  and folded into #1095 ([../plans/1095.md](../plans/1095.md), "Slices").
- **Upstream** (go-xkms, re-exported through the go-quicbaas SDK) owns the
  `device-attest-01` verifier, DICE chain verification and the AVR hardware
  backend, and with them the SDK bump.

### Order

| # | Operation | On main | Missing |
|---|-----------|---------|---------|
| 1 | Device profile | `platformctl device profile create --dice-device-id --golden-fw-hash` ([../device/cli.md §3.2](../device/cli.md)); the profile store resolves a profile by DICE device id | Nothing for the record. Enrollment does not read the two fields yet (the driver, #1095). |
| 2 | EAB, if required | `webservices[].acme.external-account-required` (`ACMEConfig.ExternalAccountRequired`); credentials through `POST /api/v1/eab/credentials` | Nothing. The bench leaves EAB off. |
| 3 | `newAccount`, then `newOrder` for a `permanent-identifier` | The ACME routes | Nothing. |
| 4 | Answer the `device-attest-01` challenge | The board signs the SHA-256 of the key authorization with its alias key; `buildChallengeMap` (`pkg/daemon/commands/serve.go`) registers `device-attest-01` through `newDeviceAttestVerifier` | The verifier itself: `newDeviceAttestVerifier` stays nil, so the challenge is not registered, until the SDK tag carries it. The client that carries the alias certificate (the driver, #1095). |
| 5 | `finalizeOrder` with the CSR the device built | The `finalizeOrder` route | The device-built CSR path (#1095). |
| 6 | Download the issued certificate | The `certificate` route | Nothing once step 5 succeeds. Putting the device in the registry (#1095). |

### Policy

A soft-rooted (`notSecure`) DICE device is admitted only through
`webservices[].acme.device-attest.allow-not-secure` (`ACMEDeviceAttestConfig`
in `pkg/webservice/v1/config.go`). It is off by default, so every existing
configuration keeps its behaviour. platformd checks every web service's ACME
configuration before it opens any listener (`acmeChallengeMaps` in
`pkg/daemon/commands/serve.go`) and refuses to start when the setting is on
without `device-attest-01` among the ACME challenges
(`ErrAllowNotSecureWithoutDeviceAttest`), or when it is on while this build
has no `device-attest-01` verifier to enforce it
(`ErrChallengeVerifierUnavailable`; on main today, see [Status](#status)).
With a verifier, platformd logs a warning at start and hands the setting to
the verifier. Use it only on a dedicated bench instance, bound to loopback:

```yaml
webservices:
  - name: bench
    bind-host: 127.0.0.1
    tls-port: 8443
    acme:
      enabled: true
      directory: https://127.0.0.1:8443/api/v1/acme/directory
      challenges: [device-attest-01]
      external-account-required: false
      device-attest:
        allow-not-secure: true
```

`bind-host: 127.0.0.1` keeps the soft-root admission off every other
interface (an empty `bind-host` binds them all), and the ACME directory URL
names the same loopback address and TLS port.

### What the run proves

This run is **attestation only**. It shows that a board's DICE evidence
answers `device-attest-01` and that the CA issues a certificate for the key
the board built; it does not complete device enrollment. Enrollment as
`docs/SPEC.md` states it (row `device-enrollment`) also needs the `enroll-01`
identity issuance, the configuration fetch over mTLS with that identity, and
the `endorse-01` QR admission, none of which the configuration above enables
or the procedure exercises, so its `run.json` attached to trusted-firmware#7
is reported as an attestation-only run. Enrollment is recorded as complete
only by a run that also performs those three steps.

### Status

On main, built ahead of the upstream tag:

- the `device-attest.allow-not-secure` setting, its start-up refusals and
  warning, checked before any listener opens;
- `buildChallengeMap`'s policy parameter and `newDeviceAttestVerifier`
  (nil: `device-attest-01` is not offered, a listed one is named in a
  start-up warning, and a configuration that sets `allow-not-secure` is
  refused);
- the run record (`test/bench/avrenroll`: `RunRecord`, `Write`, which
  refuses an incomplete record, a `fw_hash` that is not a 32-byte SHA-256, and
  a chain with anything but bare `CERTIFICATE` blocks, and publishes
  canonical `run.json` and `chain.pem` in a fresh `run-*` directory) and the
  bench helpers (`LoadBenchConfig`, which refuses an empty `TP_HW_AVR_PORT`,
  `TP_HW_AVR_OUT`, directory URL or CA, and `VerifyChainToCA`, which requires
  a non-CA client-auth leaf holding the board-built CSR's key).

Waiting:

- a go-quicbaas SDK tag with the `device-attest-01` verifier (one that sees
  the challenge payload), DICE verification and the AVR backend on a serial
  path; main pins `v0.12.0-alpha`, which has none of them;
- the enrolment driver, the device-built CSR finalize and the registry
  (#1095);
- then the `avr-enroll` integration suite, with a daemon-backed order that
  offers `device-attest-01` and refuses missing evidence, and the bench
  command `make integration-test-avr-enroll-hw TP_HW_AVR_PORT=<serial path>`,
  whose `run.json` the trusted-firmware lane attaches to trusted-firmware#7.

## Following work

- Enrolment: driving `AttestCert` into an ACME `device-attest-01` flow, with
  `dice.Verify` reached through `xkms.DICEVerify`, the go-quicbaas SDK
  re-export of go-xkms.
- The device registry: persisting tenant-scoped device identity and the
  golden `FWHash` per build.
- gatewayd wiring: scheduling collection rounds and relaying evidence.
- `platformctl` surface for collection and appraisal.
- `docs/firmware/architecture.md`'s NORMATIVE scope line should gain
  `pkg/firmware/avr/attestation/` — its scope names packages that exist, and
  this one now does.
