# TPM Attestation

> **Status: REFERENCE** · Last verified: 2026-12-23
> Quote generation, verification and IDevID attestation as built.

This document describes the remote attestation capabilities of the go-trusted-platform,
including quote generation, verification, and IDevID attestation via ACME enroll-01.

## Attestation Overview

Remote attestation proves to a verifier that a platform is in a known, trusted state
by providing cryptographic evidence of boot measurements stored in TPM PCRs.

```
┌───────────────────────────────────────────────────────────────────┐
│                     Remote Attestation Flow                       │
├───────────────────────────────────────────────────────────────────┤
│                                                                   │
│    Attester (Client)                    Verifier (Server)         │
│    ┌────────────────┐                   ┌────────────────┐        │
│    │                │                   │                │        │
│    │  1. Request  ──────────────────────▶  Generate      │        │
│    │     Nonce                          │  Nonce         │        │
│    │                │                   │                │        │
│    │  2. Receive  ◀──────────────────────  Send Nonce    │        │
│    │     Nonce                          │                │        │
│    │                │                   │                │        │
│    │  3. Generate   │                   │                │        │
│    │     Quote      │                   │                │        │
│    │     (TPM)      │                   │                │        │
│    │                │                   │                │        │
│    │  4. Send     ──────────────────────▶  5. Verify     │        │
│    │     Quote +                        │     Quote      │        │
│    │     PCRs +                         │     Signature  │        │
│    │     EventLog                       │     PCRs       │        │
│    │                │                   │     EventLog   │        │
│    │                │                   │                │        │
│    │  7. Receive  ◀──────────────────────  6. Send       │        │
│    │     Result                         │     Result     │        │
│    │                │                   │                │        │
│    └────────────────┘                   └────────────────┘        │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
```

## Quote Generation

A TPM quote is a signed statement of current PCR values:

```
┌───────────────────────────────────────────────────────────────────┐
│                        Quote Structure                            │
├───────────────────────────────────────────────────────────────────┤
│                                                                   │
│  TPMS_ATTEST                                                      │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ magic: TPM_GENERATED_VALUE (0xff544347)                     │  │
│  │ type: TPM_ST_ATTEST_QUOTE                                   │  │
│  │ qualifiedSigner: AK name (hash of public area)              │  │
│  │ extraData: SHA-256(nonce || channel binding)                │  │
│  │ clockInfo: TPM clock values                                 │  │
│  │ firmwareVersion: TPM firmware version                       │  │
│  │ attested:                                                   │  │
│  │   ┌────────────────────────────────────────────────────────┐│  │
│  │   │ pcrSelect: selected PCR indices                        ││  │
│  │   │ pcrDigest: hash of selected PCR values                 ││  │
│  │   └────────────────────────────────────────────────────────┘│  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
│  Signature (TPMT_SIGNATURE)                                       │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ sigAlg: TPM_ALG_RSASSA or TPM_ALG_ECDSA                     │  │
│  │ signature: signature over TPMS_ATTEST                       │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
```

### Quote Request Example

```go
// gRPC Quote Request
request := &platformv1.QuoteRequest{
    PcrIndices: []uint32{0, 1, 2, 3, 7, 8, 9},
    Nonce:      nonce,
}

response, err := client.Quote(ctx, request)
// response.Quote              - TPMS_ATTEST structure
// response.Signature          - Quote signature
// response.EventLog           - TPM event log
// response.ChannelBinding     - TLS exporter value the nonce was bound to
// response.SignatureAlgorithm - Scheme the quote was signed with
```

`TPMService.Quote` (`pkg/api/daemon/tpm_grpc_service.go`) reads only
`pcr_indices` and `nonce`; `ak_handle`, `ak_password` and `pcr_bank` are not
used, and `pcr_values` is not filled (read them with `GetPCRs`). The TPM never
quotes the nonce as sent: it quotes SHA-256(nonce || channel binding), where the
binding is the TLS exporter of the connection the request arrived on
(`pkg/attestation/channelbind`). A request with no TLS connection is refused.

## Quote Verification

```
┌───────────────────────────────────────────────────────────────────┐
│                      Verification Process                         │
├───────────────────────────────────────────────────────────────────┤
│                                                                   │
│  1. Verify Signature                                              │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ • Load AK public key                                        │  │
│  │ • Verify signature over quote data                          │  │
│  │ • Check signature algorithm matches AK                      │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
│  2. Verify Quote Structure                                        │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ • Check magic value (TPM_GENERATED_VALUE)                   │  │
│  │ • Verify type is TPM_ST_ATTEST_QUOTE                        │  │
│  │ • Confirm extraData matches the (bound) nonce               │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
│  3. Verify PCR Values                                             │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ • Compute hash of provided PCR values                       │  │
│  │ • Compare with pcrDigest in quote                           │  │
│  │ • Validate PCRs match expected policy                       │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
│  4. Verify Event Log (Optional)                                   │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ • Replay event log to compute expected PCRs                 │  │
│  │ • Compare computed values with attested values              │  │
│  │ • Validate event log entries                                │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
```

### Verification Example

```go
// gRPC Verify Quote Request
verifyRequest := &platformv1.VerifyQuoteRequest{
    Quote:              response.Quote,
    Signature:          response.Signature,
    AkPublic:           akPublicKey, // empty: the node's own IAK
    Nonce:              nonce,
    ChannelBinding:     response.ChannelBinding,
    SignatureAlgorithm: response.SignatureAlgorithm, // required
}

verifyResponse, err := client.VerifyQuote(ctx, verifyRequest)
// verifyResponse.Verified - true if the checks below passed
// verifyResponse.Message  - verification result details
```

`TPMService.VerifyQuote` performs steps 1 and 2 above: it checks the
TPMS_ATTEST magic and type, compares `extraData` with the nonce (or with
SHA-256(nonce || channel_binding) when a binding is given), and verifies the
signature under `signature_algorithm`; an absent or unknown algorithm is
refused. Always send the nonce you chose; a binding without a nonce is refused. An unreadable AK
key gives `verified` = `false`. Empty `quote` or `signature` is
`InvalidArgument`. It does not compare
`expected_pcrs` and does not fill `actual_pcrs`: steps 3 and 4 are left to the
caller.

## IDevID Attestation via ACME enroll-01

The platform implements device attestation using the ACME enroll-01 challenge
type for IDevID certificate issuance.

- **Device side:** `App.EnrollIdentity` (`pkg/app/enroll_identity.go`). It runs
  as the enrollment step of `CompletePlatformIdentity`, and the installer calls
  it for a diskless-nbd install. It needs the `acme.client.enrollment`
  configuration, an open TPM and the platform CA; without one of them it
  returns `ErrEnrollmentUnavailable`. `acme.client.enrollment.challenge` selects
  enroll-01 or endorse-01. One enrollment may take at most 5 minutes. It stores
  the issued IAK and IDevID certificates and imports the issuing chain. It then
  fetches the device's provisioning profile and activates it; a failure there is
  logged and does not fail the enrollment. Without `acme.client.enrollment`,
  `CompletePlatformIdentity` issues both certificates from the local platform CA.
- **Server side:** the daemon registers the `enroll-01` verifier
  (`buildChallengeMap`, `pkg/daemon/commands/serve.go`) when the web service's
  ACME `challenges` list names it.

`platformctl tpm enroll` does not run this flow: it always returns an error
([cli.md](cli.md)). The TCG-CSR handling and credential activation below run in
go-xkms, reached through the go-quicbaas SDK:

```
┌───────────────────────────────────────────────────────────────────┐
│                  ACME enroll-01 Challenge Flow                    │
├───────────────────────────────────────────────────────────────────┤
│                                                                   │
│    Client (Device)                       ACME Server              │
│    ┌────────────────┐                   ┌────────────────┐        │
│    │                │                   │                │        │
│    │  1. New Order ─────────────────────▶  Create Order │        │
│    │     (IDevID)                       │                │        │
│    │                │                   │                │        │
│    │  2. Get      ◀─────────────────────  Return        │        │
│    │     Challenge                      │  Challenge     │        │
│    │                │                   │  (enroll-01)   │        │
│    │                │                   │                │        │
│    │  3. Prepare    │                   │                │        │
│    │     TCG-CSR    │                   │                │        │
│    │     • IAK pub  │                   │                │        │
│    │     • IDevID   │                   │                │        │
│    │       pub      │                   │                │        │
│    │     • EK cert  │                   │                │        │
│    │                │                   │                │        │
│    │  4. POST     ──────────────────────▶  5. Validate   │        │
│    │     CSR to                         │     EK Cert    │        │
│    │     challenge                      │     chain      │        │
│    │     endpoint                       │                │        │
│    │                │                   │                │        │
│    │  6. Receive  ◀─────────────────────  Generate      │        │
│    │     Credential                     │  MakeCredential│        │
│    │     Blob                           │  (encrypted    │        │
│    │                │                   │   secret)      │        │
│    │                │                   │                │        │
│    │  7. Activate   │                   │                │        │
│    │     Credential │                   │                │        │
│    │     (TPM)      │                   │                │        │
│    │                │                   │                │        │
│    │  8. POST     ──────────────────────▶  9. Verify     │        │
│    │     Decrypted                      │     Secret     │        │
│    │     Secret                         │     matches    │        │
│    │                │                   │                │        │
│    │  10. Download ◀────────────────────  11. Issue     │        │
│    │      IDevID                        │     IDevID     │        │
│    │      Cert                          │     Cert       │        │
│    │                │                   │                │        │
│    └────────────────┘                   └────────────────┘        │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
```

### TCG-CSR-IDEVID Structure

The CSR is the binary `TCG_CSR_IDEVID` structure, not a PKCS#10 request:

| Field | Content |
|-------|---------|
| `StructVer` | Structure version |
| `Contents` | Size of `CsrContents` |
| `SigSz` | Size of `Signature` |
| `CsrContents` | The `TCG_IDEVID_CONTENT` below |
| `Signature` | Signature over the contents, verified with the IAK public key |

`TCG_IDEVID_CONTENT` starts with its version (`StructVer`), the hash algorithm
(`HashAlgoId`, `HashSz`) and the size of each field below. It then carries:

| Field | Content |
|-------|---------|
| `ProdModel`, `ProdSerial`, `ProdCaData` | Product model, serial number and CA data |
| `BootEvntLog` | Boot event log |
| `EkCert` | EK certificate |
| `AttestPub` | IAK public area |
| `AtCreateTkt`, `AtCertifyInfo`, `AtCertifyInfoSig` | IAK creation ticket, certify information and its signature |
| `SigningPub` | IDevID public area |
| `SgnCertifyInfo`, `SgnCertifyInfoSig` | IDevID certify information and its signature |
| `Pad` | Padding |

### Credential Activation

The ActivateCredential operation proves:
1. The EK is on the same TPM as the IAK
2. The device possesses the EK private key

```
┌───────────────────────────────────────────────────────────────────┐
│                      Credential Activation                        │
├───────────────────────────────────────────────────────────────────┤
│                                                                   │
│  Server (MakeCredential):                                         │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ 1. Generate random secret                                   │  │
│  │ 2. Encrypt secret with EK public key                        │  │
│  │ 3. Bind to IAK name (credentialBlob)                        │  │
│  │ 4. Send encrypted credential to client                      │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
│  Client (ActivateCredential):                                     │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ 1. Use the persistent EK                                    │  │
│  │ 2. Use the persistent IAK                                   │  │
│  │ 3. Call TPM2_ActivateCredential                             │  │
│  │    • Uses EK to decrypt                                     │  │
│  │    • Verifies IAK name binding                              │  │
│  │ 4. Return decrypted secret to server                        │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
```

## Event Log Verification

The daemon returns the event log and does not check it. A verifier replays it
against the quoted PCRs:

```
┌───────────────────────────────────────────────────────────────────┐
│                      Event Log Processing                         │
├───────────────────────────────────────────────────────────────────┤
│                                                                   │
│  TCG Event Log Entry (EFI_TCG2_EVENT)                             │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ PCRIndex: target PCR                                        │  │
│  │ EventType: type of measurement                              │  │
│  │ Digests[]: hash values (one per algorithm)                  │  │
│  │ EventSize: size of event data                               │  │
│  │ Event[]: event-specific data                                │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
│  Verification:                                                    │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ 1. Start with PCR initial value (all zeros)                 │  │
│  │ 2. For each event:                                          │  │
│  │    PCR[i] = Hash(PCR[i] || event.digest)                    │  │
│  │ 3. Compare computed PCR with attested value                 │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
```

### Event Log Request

```go
// Get TPM Event Log
request := &platformv1.GetEventLogRequest{}

response, err := client.GetEventLog(ctx, request)
// response.EventLog   - Raw binary event log
// response.Format     - Always "tcg2"
// response.EventCount - Number of parsed events
// response.Entries    - Parsed events (PCR index, type, digests, string)
```

The request's `format` is not read. When the log cannot be parsed, only the
raw blob is returned.

## PCR Reading

```go
// Get specific PCR values
request := &platformv1.GetPCRsRequest{
    Indices: []uint32{0, 1, 2, 3, 7, 8, 9},
    Bank:    platformv1.PCRBank_PCR_BANK_SHA256,
}

response, err := client.GetPCRs(ctx, request)
for _, pcr := range response.PcrValues {
    fmt.Printf("PCR[%d]: %x\n", pcr.Index, pcr.Value)
}
```

With no `indices` the daemon reads PCRs 0-23; with `bank` unset it returns
every bank the TPM supports.

## Attestation Policies

There is no per-policy PCR list in the configuration (`attestation.policies`
does not exist). The `attestation:` section (`config.Attestation`,
`pkg/config/attestation.go`) carries a quote PCR selection, one policy engine
block, the `workload` and `manifest` groups and the `reporting` group. Only
`reporting` changes what the daemon does; it runs the control plane's collector
and selects who may request a quote. Every key is listed in the
[attestation configuration](../attestation/engineering.md#5-configuration). The
quote and policy keys look like this:

```yaml
attestation:
  quote-pcrs: [0, 7, 9]           # example: PCRs to quote
  policy:
    engine: opa                   # opa or rego
    policy-dir: /etc/trusted-platform/policies
    default-action: deny          # allow or deny
```

The `policy` defaults are `opa`, `/etc/trusted-platform/policies` and `deny`;
validation (`PolicyConfig.Validate`) refuses an `engine` without a
`policy-dir`. Policies themselves are Rego files in `policy-dir`
(`pkg/policy/opa`). The shipped `single-node/default.yaml` has no
`attestation:` block.

The daemon loads and validates `quote-pcrs` and `policy` but acts on neither: a
quote covers the PCRs its request names, and accepting it is the verifier's
decision.

## Error Handling

| Condition | Result |
|-----------|--------|
| Quote request over a connection without TLS | Refused: there is no channel binding |
| Empty `quote` or `signature` in `VerifyQuote` | `InvalidArgument` |
| Wrong magic or type, nonce mismatch, bad signature, unknown algorithm | `verified` is `false`; `message` gives the reason |
| PCR values or event log do not match | Not checked by the daemon; the caller decides |

## Related Documentation

- [User guide](user.md#capabilities-and-default-keys) - TPM module overview
- [Architecture](architecture.md) - TPM integration details
- [Sealing](engineering.md#sealing-and-pcr-policies) - PCR-based data protection
- [PCRs](engineering.md#pcr-assignments) - Platform Configuration Register reference
- [Security](security.md) - Security considerations and CVEs
- [API Reference](api.md) - index of transports and RPCs
- [Attestation](../attestation/architecture.md) - the control plane's collector, baselines and device verdicts
- [CA ACME](../ca/acme.md) - ACME server and enroll-01

## References

### TCG Specifications

- [TCG Remote Attestation](https://trustedcomputinggroup.org/resource/tcg-attestation/)
- [TPM 2.0 Keys for Device Identity and Attestation, version 1.1](https://www.trustedcomputinggroup.org/resources/documents/tpm-2-0-keys-for-device-identity-and-attestation)
- [TCG TPM 2.0 Provisioning Guidance](https://trustedcomputinggroup.org/wp-content/uploads/TCG-TPM-v2.0-Provisioning-Guidance-Published-v1r1.pdf)

### Implementation Guides

- [TPM 2.0 Software Stack Remote Attestation](https://tpm2-software.github.io/tpm2-tss/getting-started/2019/12/18/Remote-Attestation.html)
- [Remote Attestation with tpm2-tools](https://tpm2-software.github.io/2020/06/12/Remote-Attestation-With-tpm2-tools.html)
- [TPM Remote Attestation with go-tpm and gRPC](https://github.com/salrashid123/go_tpm_remote_attestation)
- [TPM-based TLS using Attested Keys](https://github.com/salrashid123/tls_ak)
- [Issue CA-signed Certificate using TPM Public Key](https://gist.github.com/salrashid123/10320c153ad6acdc31854c9775c43c0d)

### Standards

- [ACME Device Attestation Draft](https://datatracker.ietf.org/doc/html/draft-acme-device-attest-03)
