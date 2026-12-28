# BMC Remote Attestation Architecture

> **Status: REFERENCE** · Last verified: 2026-12-27
> The `pkg/bmc/attestation` API. No BMC backend produces evidence, and no command or service of the platform uses the package. [../bmc/](../bmc/) is normative.

`pkg/bmc/attestation` defines a vendor-neutral Go API for evidence that a
baseboard management controller (BMC) produces about itself. It holds the
types, the errors and the vendor dispatch. Every vendor backend returns an
error from every method. There is no `platformctl` command for it.

`pkg/firmware/avr/attestation` implements the same `AttestationProvider` and
`Verifier` interfaces for AVR devices that run trusted-firmware. It is not a
BMC backend: it does not register itself with the vendor dispatch, and
`DetectVendor` never returns its vendor. No command or service uses it yet.

BMC attestation is separate from host attestation. Host attestation covers
the firmware, the kernel and the userspace that the host TPM measures. BMC
attestation covers the management controller and its silicon root of trust.

## Hardware compatibility

| Vendor | Backend | Every method returns | Platforms with an attestation interface |
|---|---|---|---|
| Supermicro | `StubBackend` | `ErrAttestationUnsupported` | X12 and later |
| Dell | stub | `ErrNotImplemented` | 15G and later |
| HPE | stub | `ErrNotImplemented` | iLO6 on Gen11, from the published specifications; not tested |

What the older platforms answer:

- **Supermicro X10** has no silicon root of trust. Supermicro Update Manager
  (SUM) 2.14.0 returns "Remote Attestation is not supported on this platform"
  (error 609.100). SUM states "Support only on RoT system of X12 and later
  platforms."
- **Dell 14G** with iDRAC9 firmware 7.00.00.183 returns 404 for
  `/redfish/v1/ComponentsIntegrity` and for `DellAttestationService`.

## Package layout

| Path in `pkg/bmc/attestation/` | Contents |
|---|---|
| `provider.go` | `AttestationProvider` |
| `evidence.go` | `Evidence`, `EvidenceMetadata`, the `Vendor` and `Action` constants |
| `measurement.go` | `Measurement` |
| `policy.go` | `Policy`, `Verifier`, `VerifyResult` |
| `compare.go` | `CompareResult`, `Difference` |
| `dispatch.go` | `Target`, `Register`, `DetectVendor`, `NewProvider` |
| `errors.go` | Typed errors |
| `supermicro/stub_backend.go` | Supermicro backend |
| `dell/redfish_backend.go` | Dell backend |
| `hpe/ilo_backend.go` | HPE backend |

## Core types

### Evidence

```go
type Evidence struct {
    Vendor    Vendor            // "supermicro", "dell" or "hpe"
    Action    Action            // "dump", "download", ...
    ID        string            // vendor-specific identifier, if any
    Nonce     []byte            // caller-supplied freshness nonce
    CreatedAt time.Time
    Raw       []byte            // opaque vendor data
    Metadata  map[string]string // vendor-specific
}
```

`Raw` is opaque. A caller stores it as it is and passes the evidence back to
`GetInfo` or `Compare`. Only the vendor backend parses it.

### AttestationProvider

```go
type AttestationProvider interface {
    Dump(ctx context.Context, nonce []byte) (*Evidence, error)
    List(ctx context.Context) ([]EvidenceMetadata, error)
    Download(ctx context.Context, id string) (*Evidence, error)
    Delete(ctx context.Context, id string) error
    GetInfo(ctx context.Context, ev *Evidence) (*Measurement, error)
    Compare(ctx context.Context, live, ref *Evidence) (*CompareResult, error)
}
```

### Measurement

The parsed form of an evidence blob, returned by `GetInfo`: vendor, creation
time, nonce echo, certificate chain, PCR bank, digest and vendor-specific
attributes. A vendor may leave fields empty.

### Policy and Verifier

```go
type Verifier interface {
    Verify(ctx context.Context, ev *Evidence, pol *Policy) (*VerifyResult, error)
}
```

A `Policy` holds the allowed vendors, whether a nonce echo is required, the
trusted issuers, an optional reference `Evidence` and a maximum age in
seconds. `Verifier` is separate from `AttestationProvider`, so evidence can be
checked without access to the BMC. The package has no implementation of
`Verifier` for BMC evidence.

## Vendor detection and dispatch

`NewProvider(ctx, client, target)` returns the backend for a BMC. It uses
`Target.Manufacturer` when it is set. Otherwise it calls `GetSystemInfo` on
the `bmc.Client`. `DetectVendor` trims the manufacturer string and ignores
case:

| Manufacturer | Vendor |
|---|---|
| contains `supermicro` or `super micro` | Supermicro |
| contains `dell` | Dell |
| contains `hpe` or `hewlett`, or starts with `hp ` | HPE |
| anything else | `ErrUnsupportedVendor` |

Each backend registers itself with `Register` in its `init` function. A
program must import the backend packages it wants to use.

## What a real backend needs

- **Hardware**: a platform from the compatibility table. The stubs cannot be
  replaced by software on the older platforms.
- **Supermicro**: the SUM attestation wire protocol is not publicly
  documented. The platform does not run the `sum` program.
- **Dell and HPE**: a Redfish client for the vendor's attestation resources.
- **Verification**: an implementation of `Verifier`, and a caller that applies
  the result.
