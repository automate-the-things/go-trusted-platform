# DNSSEC Signing

> **Status: REFERENCE** · Last verified: 2026-12-23
> DNSSEC zone signing in `pkg/dns`, with keys held in the go-quicbaas KMS.

## Overview

DNSSEC signs the records of a zone so that a validating resolver can detect a
forged or altered answer. `pkg/dns` signs zones and stores the signatures,
the denial records and the DS record in the zone. The private keys are
generated and held by the go-quicbaas KMS (`dns.NewQuicBaaSKMSKeyStore`, wired
in `newDNSService` and `App.StartDNS`).

### Signatures in answers

The DNS server does not act on the DNSSEC OK (DO) bit. An answer, a referral or
a negative answer never carries RRSIG, NSEC or NSEC3 records on its own
(`buildResponse`, `pkg/dns/plugin.go`). The stored records are returned to a
query for their own type:

```bash
dig RRSIG example.com @127.0.0.1 -p 8053
dig DNSKEY example.com @127.0.0.1 -p 8053
```

They are also included in a [zone transfer](zone-transfer.md). A validating
resolver that queries this server directly therefore cannot validate its
answers. Do not submit a DS record to the parent zone while this server is the
only authority for the zone: a DS at the parent makes validating resolvers
reject unsigned answers.

### Key Custody

- **Generation and storage** - the KSK and ZSK are generated in the go-quicbaas KMS on the first signing of a zone, then loaded from it
- **Store** - not selectable: `pkg/dns` sends the KMS the key ID, algorithm and usage only, and does not read the `store:` field of a key configuration
- **Tenant scope** - every key ID carries the zone's tenant (see [Tenant-Scoped Key IDs](#tenant-scoped-key-ids))

## Key Types

### KSK (Key Signing Key)

The Key Signing Key signs the DNSKEY RRset and establishes the chain of trust.

| Property | Value |
|----------|-------|
| **Purpose** | Signs the DNSKEY RRset |
| **Flags** | 257 (SEP bit set) |
| **Lifetime** | `ksk.lifetime` must be a positive duration (`365d`, `720h`), else startup fails with `ErrInvalidKeyLifetime`; nothing acts on it: there is no automatic rollover |
| **Parent zone** | The parent's DS record names this key |

Signing creates a DS (Delegation Signer) record for the KSK in the zone itself.
Nothing sends it to the parent zone.

### ZSK (Zone Signing Key)

The Zone Signing Key signs all resource records in the zone.

| Property | Value |
|----------|-------|
| **Purpose** | Signs all other RRsets |
| **Flags** | 256 |
| **Lifetime** | `zsk.lifetime` must be a positive duration (`365d`, `720h`), else startup fails with `ErrInvalidKeyLifetime`; nothing acts on it: there is no automatic rollover |
| **Parent zone** | Not referenced |

Neither key can be rolled over today; see [Key Rollover](dnssec-rollover.md).

## Supported Algorithms

The following algorithms are supported via go-quicbaas key management:

| Algorithm | ID | Status | Notes |
|-----------|-----|--------|-------|
| ECDSAP256SHA256 | 13 | Recommended | Default algorithm, good balance of security and performance |
| ECDSAP384SHA384 | 14 | Supported | Higher security for sensitive zones |
| RSASHA256 | 8 | Supported | Legacy compatibility, larger signatures |
| RSASHA512 | 10 | Supported | Legacy compatibility, larger key sizes |
| ED25519 | 15 | Supported | Modern, compact signatures |
| ED448 | 16 | Not supported | An unrecognised algorithm falls back to ECDSAP256SHA256 |

### Algorithm Selection

The DNSSEC configuration uses the platform's standard KeyConfig pattern. The
algorithm number is derived from it (`keyConfigToDNSSECAlgorithm`,
`pkg/dns/dnssec.go`):

| KeyConfig | DNSSEC algorithm |
|-----------|------------------|
| `RSA`, `signature-algorithm` containing SHA512 or SHA-512 | RSASHA512 (10) |
| `RSA`, any other `signature-algorithm` | RSASHA256 (8) |
| `ECDSA`, curve P-384 | ECDSAP384SHA384 (14) |
| `ECDSA`, any other curve | ECDSAP256SHA256 (13) |
| `Ed25519` | ED25519 (15) |
| anything else, or no key configured | ECDSAP256SHA256 (13) |

```yaml
# Recommended for most deployments (ECDSAP256SHA256)
dnssec:
  enabled: true
  default-key:
    algorithm: ECDSA
    ecc:
      curve: P-256
    signature-algorithm: ECDSA-SHA256
    hash: SHA-256

# High security environments (ECDSAP384SHA384)
dnssec:
  enabled: true
  default-key:
    algorithm: ECDSA
    ecc:
      curve: P-384
    signature-algorithm: ECDSA-SHA384
    hash: SHA-384

# Modern deployments (ED25519)
dnssec:
  enabled: true
  default-key:
    algorithm: Ed25519
    signature-algorithm: Ed25519
    hash: SHA-256
```

## Key Storage

DNSSEC keys are created in the go-quicbaas KMS (see [Key Custody](#key-custody)).
The backend is not selectable from the `dnssec:` configuration.

### Tenant-Scoped Key IDs

DNSSEC keys are stored in the KMS under tenant-scoped IDs (`makeKeyID`, `pkg/dns/dnssec_keystore.go`):

```
dnssec_{tenant_id}_{zone_name}_{key_type}
```

| Component | Description | Example |
|-----------|-------------|---------|
| `tenant_id` | The zone's tenant identifier | `tenant-abc` |
| `zone_name` | Zone name, trailing dot trimmed, dots replaced by hyphens | `example-com` |
| `key_type` | Key type identifier | `ksk`, `zsk` |

**Example key IDs:**
- `dnssec_tenant-abc_example-com_ksk` - KSK for example.com
- `dnssec_tenant-abc_example-com_zsk` - ZSK for example.com

Two tenants therefore never share a zone key.

### Key Configuration

```yaml
dnssec:
  enabled: true
  default-key:
    algorithm: ECDSA
    ecc:
      curve: P-256
    signature-algorithm: ECDSA-SHA256
    hash: SHA-256

  ksk:
    ttl: 86400      # DNSKEY TTL

  zsk:
    ttl: 3600
```

## Zone Signing Process

The zone signing process follows these steps:

```
1. Generate/Retrieve Keys     2. Create DNSKEY Records
   ┌────────────────┐            ┌──────────────────┐
   │ KSK from       │            │ DNSKEY (257)     │
   │ go-quicbaas    │            │ DNSKEY (256)     │
   ├────────────────┤            └──────────────────┘
   │ ZSK from       │                     │
   │ go-quicbaas    │                     ▼
   └────────────────┘         3. Sign DNSKEY RRset
                                 ┌──────────────────┐
                                 │ RRSIG (DNSKEY)   │
                                 │ signed with KSK  │
                                 └──────────────────┘
                                          │
                                          ▼
                              4. Sign All Other RRsets
                                 ┌──────────────────┐
                                 │ RRSIG (A)        │
                                 │ RRSIG (AAAA)     │
                                 │ RRSIG (MX)       │
                                 │ signed with ZSK  │
                                 └──────────────────┘
                                          │
                                          ▼
                              5. Generate NSEC/NSEC3 Chain
                                 ┌──────────────────┐
                                 │ NSEC3 records    │
                                 │ RRSIG (NSEC3)    │
                                 └──────────────────┘
                                          │
                                          ▼
                              6. Generate DS (SHA-256)
                                 ┌──────────────────┐
                                 │ DS for the KSK,  │
                                 │ stored in zone   │
                                 └──────────────────┘
```

Each run clears the zone's DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM and DS
records and regenerates them (`DNSSECService.SignZone`, `pkg/dns/dnssec.go`).
Keys are generated on first use and reused afterwards; a stored key whose key
tag is 0 is replaced. With `dnssec.enabled`,
every zone save signs the zone (`Service.Save`).

### Signing Example

Sign with `platformctl dns dnssec sign <zone>` and read the DS records with
`platformctl dns dnssec status <zone>` ([CLI](cli.md)), or through the REST or
gRPC API:

```bash
# Sign a zone and save it; the response is the signed zone
curl -X POST https://<host>:8443/api/v1/dns/zones/example.com/sign
```

The gRPC equivalent is `DNSService.SignZone`. Signing with DNSSEC disabled
fails with `ErrDNSSECNotEnabled`.

## Denial of Existence

Signing generates a chain of NSEC or NSEC3 records that prove a name does not
exist. `nsec-mode: nsec3` selects NSEC3; any other value uses NSEC. The server
does not add the chain to negative answers (see
[Signatures in answers](#signatures-in-answers)).

### NSEC

NSEC records create a sorted chain of all names in the zone:

| Property | Description |
|----------|-------------|
| **Ordering** | Canonical DNS name ordering |
| **Type Bitmap** | Lists all record types at each name |
| **Chain** | Last record points to first (circular) |
| **Proof** | Proves name falls between two existing names |

```
; NSEC chain example
alpha.example.com.  NSEC beta.example.com. A AAAA RRSIG NSEC
beta.example.com.   NSEC gamma.example.com. A MX RRSIG NSEC
gamma.example.com.  NSEC alpha.example.com. A RRSIG NSEC
```

**Limitation:** NSEC allows zone enumeration by walking the chain.

### NSEC3

NSEC3 uses hashed names to make zone enumeration harder:

| Property | Description |
|----------|-------------|
| **Hash Algorithm** | SHA-1 (mandatory per RFC 5155) |
| **Iterations** | Additional hash rounds (recommend 0-1) |
| **Salt** | The `nsec3-salt` value as configured; empty means no salt |
| **Opt-Out** | Not used: the NSEC3 flags are 0, so every name is covered |
| **FIPS** | **Unavailable.** A FIPS-activated node refuses to start — see below |

#### NSEC3 is unavailable under FIPS activation

A node started with `GODEBUG=fips140=on` or `GODEBUG=fips140=only` and
`nsec-mode: nsec3` fails to start with `ErrFIPSNSEC3Unsupported`. The kernel's
FIPS mode alone does not set `GODEBUG` ([FIPS mode](../fips/architecture.md)),
so it does not trigger this.

RFC 5155 registers one NSEC3 hash algorithm, SHA-1, which is not approved for
FIPS use, so there is no other algorithm to select. The check runs at startup so
that a node does not come up unable to sign.

Options for a FIPS deployment:

| Option | Consequence |
|---|---|
| `nsec-mode: nsec` | Signed zones work. NSEC permits zone enumeration: walking the chain reveals every name. It is not applied automatically. |
| Do not activate FIPS on that node | NSEC3 works; the node is outside the FIPS boundary. |

Only NSEC3 is refused. A FIPS node with `nsec-mode: nsec`, or with DNSSEC
disabled, starts normally.

```yaml
dnssec:
  enabled: true
  default-key:
    algorithm: ECDSA
    ecc:
      curve: P-256
    signature-algorithm: ECDSA-SHA256
    hash: SHA-256
  nsec-mode: nsec3
  nsec3-iterations: 1
  nsec3-salt: ""          # Empty means no salt
```

### NSEC3 vs NSEC

| Aspect | NSEC | NSEC3 |
|--------|------|-------|
| Zone Enumeration | Possible | Harder: names are hashed |
| Response Size | Smaller | Larger |
| CPU Usage | Lower | Higher |
| Complexity | Simple | Complex |
| Recommendation | Internal zones | Public zones |

## DS Record Generation

The DS (Delegation Signer) record links the child zone to the parent.

### Digest Type

Each signing run generates one DS record for the KSK with digest type 2,
SHA-256 (`GenerateDS`, `pkg/dns/dnssec.go`), and stores it in the zone.

### Reading DS Records

```bash
# The ds_records field holds the DS record(s) for submission to the parent
curl https://<host>:8443/api/v1/dns/zones/example.com/dnssec
```

The response carries `enabled`, `zone_signed`, `keys` (DNSKEY) and
`ds_records`. The gRPC equivalent is `DNSService.GetDNSSECStatus`.

### Parent Zone Submission

The platform does not submit the DS record. Read
[Signatures in answers](#signatures-in-answers) first: submit a DS only when
every authority for the zone serves signatures.

1. Read the DS record from `GET /api/v1/dns/zones/{zone}/dnssec`
2. Submit the DS record to registrar or parent zone operator
3. Wait for propagation (check with `dig DS example.com @parent-ns.example`)

## Configuration

### Complete Configuration Reference

```yaml
dnssec:
  # Enable DNSSEC signing
  enabled: true

  # Default key configuration (used if KSK/ZSK don't specify their own)
  # Uses platform's standard KeyConfig pattern for algorithm specification
  default-key:
    algorithm: ECDSA           # RSA, ECDSA, or Ed25519
    ecc:
      curve: P-256             # P-256 or P-384 for ECDSA
    signature-algorithm: ECDSA-SHA256
    hash: SHA-256

  # Signature validity; a value that does not parse means 30d
  signature-expiry: 30d

  # Denial of existence configuration
  nsec-mode: nsec3             # nsec or nsec3
  nsec3-iterations: 1          # 0-1 recommended per RFC 9276
  nsec3-salt: ""               # Empty means no salt

  # Key Signing Key configuration
  ksk:
    # Optional: Override default-key with different key config
    # key:
    #   algorithm: ECDSA
    #   ecc:
    #     curve: P-384
    #   signature-algorithm: ECDSA-SHA384
    #   hash: SHA-384

    # Checked at startup, not acted on: there is no automatic rollover
    lifetime: 365d

    # DNSKEY record TTL
    ttl: 86400

  # Zone Signing Key configuration
  zsk:
    # Optional: Override default-key
    # key:
    #   algorithm: ECDSA
    #   ecc:
    #     curve: P-256
    #   signature-algorithm: ECDSA-SHA256
    #   hash: SHA-256

    lifetime: 30d
    ttl: 3600
```

### Minimal Configuration

```yaml
dnssec:
  enabled: true
  default-key:
    algorithm: ECDSA
    ecc:
      curve: P-256
    signature-algorithm: ECDSA-SHA256
    hash: SHA-256
  signature-expiry: 30d
  nsec-mode: nsec3
  nsec3-iterations: 1
```

### Algorithm Precedence

A zone uses one algorithm for both keys. It is taken from the first of: the
zone's own KSK key config, its ZSK key config, the global `ksk.key`, the
global `zsk.key`, then `default-key` (`getAlgorithmForZone`,
`pkg/dns/dnssec.go`). Setting `ksk.key` to P-384, as below, makes **both**
keys ECDSAP384SHA384:

```yaml
dnssec:
  enabled: true
  default-key:
    algorithm: ECDSA
    ecc:
      curve: P-256
    signature-algorithm: ECDSA-SHA256
    hash: SHA-256

  ksk:
    key:
      algorithm: ECDSA
      ecc:
        curve: P-384
      signature-algorithm: ECDSA-SHA384
      hash: SHA-384
    ttl: 86400

  zsk:
    ttl: 3600
```

## Signing and Status

DNSSEC is switched on for the whole server by `dnssec.enabled`; there is no
per-zone enable or disable.

| Operation | CLI | REST | gRPC |
|-----------|-----|------|------|
| Sign a zone | `platformctl dns dnssec sign <zone>` | `POST /api/v1/dns/zones/{zone}/sign` | `DNSService.SignZone` |
| DNSSEC status, DNSKEY and DS records | `platformctl dns dnssec status <zone>` | `GET /api/v1/dns/zones/{zone}/dnssec` | `DNSService.GetDNSSECStatus` |

See [api-reference-rest.md](api-reference-rest.md).

## Troubleshooting

### Common Issues

| Issue | Cause | Solution |
|-------|-------|----------|
| Chain of trust broken | DS record at the parent missing or wrong | Submit the current DS to the parent |
| Signatures expired | Zone not re-signed within `signature-expiry` (default 30d) | Save the zone or `POST .../sign` |
| A validating resolver answers SERVFAIL | A DS exists at the parent and the answers carry no signatures | Remove the DS at the parent (see [Signatures in answers](#signatures-in-answers)) |
| `KSK validation failed (stale keys from previous install? ...)` | Keys left from an earlier install | Clean the data directory and retry |

### Verification Commands

```bash
# The zone's DNSKEY records
dig DNSKEY example.com @ns1.example.com

# The stored signatures at the apex
dig RRSIG example.com @ns1.example.com

# The DS record at the parent
dig DS example.com @parent-ns.example
```

## Related Documentation

| Document | Description |
|----------|-------------|
| [Key Rollover](dnssec-rollover.md) | What the code does with zone keys; rollover is not implemented |
| [Security](security.md) | DNS security model |
| [Configuration](configuration.md) | Complete configuration reference |
| [Architecture](architecture.md) | DNS system architecture |
| [Zones](zones.md) | Zone management |

## See Also

- [RFC 4033 - DNS Security Introduction](https://datatracker.ietf.org/doc/html/rfc4033)
- [RFC 4034 - Resource Records for DNSSEC](https://datatracker.ietf.org/doc/html/rfc4034)
- [RFC 4035 - Protocol Modifications for DNSSEC](https://datatracker.ietf.org/doc/html/rfc4035)
- [RFC 5155 - NSEC3](https://datatracker.ietf.org/doc/html/rfc5155)
- [RFC 9276 - NSEC3 Guidance](https://datatracker.ietf.org/doc/html/rfc9276)
- [KMS Documentation](../kms/architecture.md)
