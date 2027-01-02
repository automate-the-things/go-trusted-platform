# DNS Architecture

> **Status: NORMATIVE** · Scope: `pkg/dns/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

## The problem

A platform that issues its own certificates, runs its own network zones and
attests its own workloads cannot outsource name resolution for those things. The
names have to be authoritative somewhere the platform controls, they have to be
signed, and — for DANE and for ACME DNS-01 — the certificate story depends on
being able to publish records on demand.

## The shape chosen

Authoritative DNS **inside the platform**, with CoreDNS as the serving engine and
the platform as the source of truth. The Corefile is **generated**
(`NewCorefileForServer`) from the `dns` configuration: each listener's port and
forwarders, and `dns64`. Nothing reads a hand-maintained one.

DNSSEC signing keys live in a pluggable key store with three backends (xkms,
quicbaas KMS, SDK), so key custody is not fixed in the DNS code. platformd uses
the quicbaas KMS store.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Delegate to an external DNS provider** | ACME DNS-01 and DANE both need records published on demand, under platform control, at platform speed. An external provider puts a third party and an API rate limit in the path of certificate issuance. |
| **Hand-maintained zone files** | Zone content is derived from platform state — device registrations, network zones, service endpoints. A hand-maintained file drifts from the state it is supposed to describe, silently. |
| **Writing a DNS server from scratch** | CoreDNS already handles the protocol correctly. What the platform adds is authority over content and key custody, not wire-format parsing. |
| **A single fixed DNSSEC key store** | Where the keys live is a custody decision, separate from how a zone is signed. The key store is an interface (`DNSSECKeyStore`) with three implementations for that reason. |
| **An open record-type set** | Records are constructed by type-specific constructors and parsed by type-specific cases. An open set means a type that can be written and not read. The set is closed: `RecordType` has 16 values (`platform_dns.proto`), nine of them writable through the API (`recordKindOrder`, `pkg/dns/record_kinds.go`: A, AAAA, CNAME, MX, NS, TXT, SRV, CAA, TLSA). SOA and the DNSSEC types are written only by zone creation and signing (`ErrRecordTypeNotWritable`); anything else is `ErrRecordTypeNotSupported`. |

## Component boundaries

| Piece | Package | Owner |
|---|---|---|
| Service façade, zones, records | `pkg/dns/service.go`, `dao/` (the `ZoneDAO` interface only), `entities/` | this repo |
| Client-side resolver configuration (`dns.resolver`) | `pkg/dns/resolver.go` | this repo |
| Forwarding | CoreDNS's `forward` plugin, configured by `pkg/dns/corefile.go` | CoreDNS |
| DNSSEC signing and status | `pkg/dns/dnssec.go` | this repo |
| DNSSEC key stores | `pkg/dns/dnssec_keystore*.go` | this repo — **backed by the stack's KMS** |
| CoreDNS integration | `pkg/dns/corefile.go`, `plugin.go`, `parser.go` | this repo |
| Zone transfer | `pkg/dns/axfr.go` | this repo |
| Attestation-aware records (a package no runtime code imports) | `pkg/dns/attestation/` | this repo |
| **Key management** | consumed through the quicbaas SDK / xkms adapter | **not this repo** |
| **Storage** | consumed through the quicbaas SDK | **not this repo** |
| **ACME issuance** | reached through the stack — [`docs/ca/`](../ca/) | **not this repo** |

## Trust boundaries

1. **Registrant → DNS service.** Crossed by a zone registration request.
   `allow-registration`, `allow-external-registration` and
   `allow-internal-registration` decide which names are accepted. All three are
   off by default; turning one on is a trust decision, not a convenience toggle.
2. **DNS service → key store → KMS.** The DNS service holds a signer, not
   the private key: with the quicbaas KMS store every signature is a KMS call.
3. **Resolver → forwarders.** Forwarded queries leave the platform. Forwarder
   choice is a privacy and integrity decision.
4. **Zone transfer (AXFR).** A zone transfer discloses the full zone. It is
   refused unless `dns.transfer` is enabled and the request comes over TCP,
   signed with one of its configured TSIG keys and that key's own algorithm
   ([Zone transfer](engineering.md#zone-transfer-axfr)).

## What this feature deliberately does not do

- **It does not manage keys.** Key material comes from the stack.
- **It does not issue certificates.** It publishes the records ACME and DANE
  need; issuance is [`docs/ca/`](../ca/).
- **It does not serve a recursive resolver to arbitrary clients.** It is
  authoritative for platform zones with forwarders for the rest.
- **It does not translate packets.** DNS64 synthesises the AAAA answers that
  send an IPv6-only client at a NAT64 translator; the translator itself is the
  gateway's, and this half is useless without it.
- Its CLI is `platformctl dns` ([cli.md](cli.md)), a client of the same API.

## System Overview

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           Trusted Platform                              │
│                    (Single Binary, Modular Features)                    │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │                       DNS Module (pkg/dns/)                       │  │
│  │                        [Enabled via config]                       │  │
│  │                                                                   │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌───────────┐ │  │
│  │  │    DNS      │  │  Trusted    │  │    Zone     │  │   Query   │ │  │
│  │  │   Service   │  │  Platform   │  │     DAO     │  │   Parser  │ │  │
│  │  │             │  │   Plugin    │  │             │  │           │ │  │
│  │  │ - Register  │  │ - ServeDNS  │  │ - GetByName │  │ - Validate│ │  │
│  │  │ - Zones     │  │ - Security  │  │ - quicbaas  │  │ - Parse RR│ │  │
│  │  │ - Resolver  │  │ - Logging   │  │ - CRUD      │  │ - RFC 1035│ │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘  └───────────┘ │  │
│  │                                                                   │  │
│  │  ┌─────────────────────────────────────────────────────────────┐  │  │
│  │  │                    CoreDNS Integration                      │  │  │
│  │  │                                                             │  │  │
│  │  │  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌─────────────┐  │  │  │
│  │  │  │ Corefile │─▶│ Plugin   │─▶│ Forward  │─▶│   Query     │  │  │  │
│  │  │  │ (Dynamic)│  │ Chain    │  │ (Ext)    │  │ Resolution  │  │  │  │
│  │  │  └──────────┘  └──────────┘  └──────────┘  └─────────────┘  │  │  │
│  │  └─────────────────────────────────────────────────────────────┘  │  │
│  └───────────────────────────────────────────────────────────────────┘  │
│                                    │                                    │
│                                    │ uses                               │
│                                    ▼                                    │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │                     Dual-Server Architecture                      │  │
│  │                                                                   │  │
│  │  ┌──────────────────────────┐   ┌──────────────────────────┐      │  │
│  │  │    Internal Server       │   │    Public Server         │      │  │
│  │  │    (Port 9053)           │   │    (Port 8053)           │      │  │
│  │  │                          │   │                          │      │  │
│  │  │ - Private zones          │   │ - Public zones           │      │  │
│  │  │ - Private TLDs           │   │ - IANA TLDs              │      │  │
│  │  │ - Internal forwarders    │   │ - External forwarders    │      │  │
│  │  │ - LAN resolution         │   │ - Internet resolution    │      │  │
│  │  └──────────────────────────┘   └──────────────────────────┘      │  │
│  └───────────────────────────────────────────────────────────────────┘  │
│                                    │                                    │
│                                    │ stores                             │
│                                    ▼                                    │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │                     Datastore (dns/zones)                         │  │
│  │                                                                   │  │
│  │           ┌─────────────┐             ┌─────────────┐             │  │
│  │           │   ZoneDAO   │────────────▶│  quicbaas   │             │  │
│  │           │   (iface)   │             │  (storage)  │             │  │
│  │           └─────────────┘             └─────────────┘             │  │
│  └───────────────────────────────────────────────────────────────────┘  │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

## Components

### DNS Service

The DNS Service (`pkg/dns/service.go`) provides the core zone and record management operations:

- Zone operations (`CreateZone`, `Save`, `Zone`, `ListZones`, `Delete`)
- Record operations (`AddRecord`, `GetRecord`, `ListRecords`, `DeleteRecord`)
- Lookups in the stored zones (`Resolve`)
- Host and device registration
- Internal/external zone separation
- Custom net.Resolver for platform DNS lookups
- Domain name parsing and validation

### TrustedPlatformPlugin

The TrustedPlatformPlugin (`pkg/dns/plugin.go`) integrates with CoreDNS as a custom plugin:

- Implements `plugin.Handler` interface
- Handles incoming DNS queries via `ServeDNS`
- Zone lookup by query name
- Security enforcement for internal/public zone separation
- RFC 1035 compliant query validation
- Security logging for policy violations

### Zone DAO

`pkg/dns/dao` declares only the `ZoneDAO` interface (`pkg/dns/dao/types.go`):
`datastore.GenericDAO[*entities.Zone]` plus `GetByName`. There is one
implementation, the quicbaas-backed `ZoneDAO` in `pkg/storage/quicbaas`, which
`Datastore.ZoneDAO` returns (`pkg/dns/datastore.go`). There is no kvstore or
objstore backend.

### Parser

The Parser (`pkg/dns/parser.go`) handles DNS record parsing and validation:

- Record lookup by query type (`recordParserFuncs`): A, AAAA, MX, CNAME, NS,
  SOA, TXT, SRV, CAA, TLSA, DNSKEY, DS, RRSIG, NSEC, NSEC3, NSEC3PARAM
- Owner-name matching against the query name (`pkg/dns/owner.go`): a record
  answers only the name it owns, resolved from either the relative (`www`, `@`)
  or fully qualified (`www.example.com.`) stored form. There is no wildcard
  synthesis, and the SOA answers at the zone apex only. An RRSIG answers at
  the owner of the RRset it signs.
- Query validation per RFC 1035
- Domain name parsing via publicsuffix
- Hostname, subdomain, and TLD extraction

Negative answers are built by `buildResponse` (`pkg/dns/plugin.go`), which
separates NXDOMAIN from NODATA per RFC 2308 §2 and cites the zone SOA in the
authority section. See [resolution.md](resolution.md) for the rules.

### Configuration

Configuration (`pkg/dns/config.go`) defines the DNS module settings:

- Dual-server configuration (internal/public)
- Zone definitions embedded in config
- Forwarder lists for upstream DNS
- Registration policy settings
- IP address configuration (IPv4/IPv6)

## Data Model

### Zone Entity

```go
type Zone struct {
    ID                    uint64            // Unique zone identifier
    Name                  string            // Zone name (e.g., "example.com.")
    TenantID              string            // Tenant that owns this zone
    TTL                   uint32            // Zone TTL
    KSK                   *common.KeyConfig // Per-zone key signing key config
    ZSK                   *common.KeyConfig // Per-zone zone signing key config
    RecordSet             RecordSet         // All DNS records
    Description           string            // Zone description
    Internal              bool              // Internal vs public zone flag
    CreatedAt             time.Time         // Creation time
    UpdatedAt             time.Time         // Last change
    PendingAddressRecords []string          // Address records held back until a public address is configured
}

// IsOwnedBy checks if the zone belongs to the specified tenant
func (z *Zone) IsOwnedBy(tenantID string) bool {
    return z.TenantID == tenantID
}
```

### Multi-Tenant Zone Isolation

The DNS service implements tenant-based zone isolation to support multi-tenant deployments:

```
┌─────────────────────────────────────────────────────────────────┐
│                    Multi-Tenant DNS Architecture                 │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│   ┌─────────────────────────────────────────────────────────┐   │
│   │                   DNS Service Layer                     │   │
│   │                                                         │   │
│   │   TenantID: "platform"                                  │   │
│   │   ┌──────────────────────────────────────────────────┐  │   │
│   │   │  authorizeZoneAccess(zone, action)               │  │   │
│   │   │  • Verify caller TenantID matches zone TenantID  │  │   │
│   │   │  • Log unauthorized access attempts              │  │   │
│   │   │  • Return ErrUnauthorizedZoneAccess if denied    │  │   │
│   │   └──────────────────────────────────────────────────┘  │   │
│   └─────────────────────────────────────────────────────────┘   │
│                              │                                   │
│              ┌───────────────┼───────────────┐                   │
│              ▼               ▼               ▼                   │
│   ┌─────────────────┐ ┌─────────────────┐ ┌─────────────────┐   │
│   │ Zone: example.  │ │ Zone: internal. │ │ Zone: tenant-b. │   │
│   │ TenantID:       │ │ TenantID:       │ │ TenantID:       │   │
│   │ "platform"      │ │ "platform"      │ │ "tenant-b"      │   │
│   │                 │ │                 │ │                 │   │
│   │ ✓ Accessible    │ │ ✓ Accessible    │ │ ✗ Denied        │   │
│   └─────────────────┘ └─────────────────┘ └─────────────────┘   │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

**Key Features:**

| Feature | Description |
|---------|-------------|
| Automatic TenantID Assignment | New zones inherit TenantID from the DNS service |
| Ownership Verification | `Save`, `SaveAndSign`, `SignZone`, `Delete` and `Zone` call `authorizeZoneAccess`; `ListZones` returns only the service tenant's zones |
| DNSSEC Key Isolation | Key IDs are tenant-scoped: `dnssec_{tenantID}_{zoneName}_{keyType}` (`makeKeyID`, `pkg/dns/dnssec_keystore.go`) |
| Refusal Logging | A refused access is logged as a warning with both tenant IDs, the zone and the action |

### RecordSet

```go
type RecordSet struct {
    ARecords          []*ARecord          // IPv4 address records
    AAAARecords       []*AAAARecord       // IPv6 address records
    CAARecords        []*CAARecord        // Certification authority authorization
    CNAMERecords      []*CNAMERecord      // Canonical name records
    DNSKEYRecords     []*DNSKEYRecord     // DNSSEC public keys
    DSRecords         []*DSRecord         // Delegation signer records
    MXRecords         []*MXRecord         // Mail exchange records
    NSECRecords       []*NSECRecord       // Authenticated denial (NSEC)
    NSEC3Records      []*NSEC3Record      // Authenticated denial (NSEC3)
    NSEC3PARAMRecords []*NSEC3PARAMRecord // NSEC3 parameters
    NSRecords         []*NSRecord         // Name server records
    RRSIGRecords      []*RRSIGRecord      // Resource record signatures
    SOARecord         SOARecord           // Start of authority
    SRVRecords        []*SRVRecord        // Service records
    TLSARecords       []*TLSARecord       // DANE certificate association
    TXTRecords        []*TXTRecord        // Text records
}
```

### DNSSEC Records

| Record Type | Purpose |
|-------------|---------|
| DNSKEY | Zone signing public key |
| DS | Delegation signer for chain of trust |
| RRSIG | Signature over resource record sets |
| NSEC | Authenticated denial of existence |
| NSEC3 | Hashed authenticated denial of existence |
| NSEC3PARAM | NSEC3 hash parameters for the zone |

### Datastore Partition

All DNS zone data is stored under the partition:
```
dns/zones
```

A zone's ID is `util.NewID([]byte(zoneName))`, a hash of its name with the
trailing dot, so the same name always gives the same ID. Queries and API calls
look a zone up by that ID. A zone in the configuration that sets its own `id`
is stored under that one and is not found by name, so leave `id` unset.

## CoreDNS Integration

### Dynamic Corefile Generation

The platform dynamically generates CoreDNS Corefiles at runtime:

```go
// Basic Corefile
.:{port} {
    trustedPlatform
    log
    chaos
}

// With forwarders
.:{port} {
    trustedPlatform
    log
    chaos
    forward . {forwarder1} {forwarder2}
}

// With DNS64 synthesis on this listener
.:{port} {
    trustedPlatform
    log
    chaos
    dns64 {
        prefix 64:ff9b::/96
    }
    forward . {forwarder1} {forwarder2}
}
```

An empty forwarder list renders no `forward` directive rather than a `forward .`
with no upstream, which CoreDNS refuses at setup. The `dns64` block also gets
`translate_all` when `dns64.translate-all` is set, and `allow_ipv4` when
`dns64.allow-ipv4` is set.

### Plugin Registration

The TrustedPlatformPlugin registers with CoreDNS during initialization:

```go
dnsserver.Directives = []string{
    "dns64",
    "trustedPlatform",
    "log",
    "chaos",
    "forward",
}
```

`dns64` is ordered **ahead of** `trustedPlatform`. The plugin lets the rest of
the chain answer an AAAA question and synthesises only when that answer carried
no AAAA, so it must wrap the authoritative plugin rather than sit behind it.
Behind it there would be nothing to intercept for the platform's own zones, and
RFC 7050 prefix discovery would not work at all — the `ipv4only.arpa` answer the
plugin synthesises from is served by `trustedPlatform`. Questions that are not
AAAA in class IN pass straight through, and so do questions that arrive over IPv4
unless `allow-ipv4` is set. The plugin is not instantiated on a listener that
`dns64.servers` does not name (an empty list means the internal one only), nor
anywhere when DNS64 is not enabled. See
[engineering.md](engineering.md) for the full contract, including the
DNSSEC caveat: the upstream plugin synthesises regardless of the DO bit, so a
validating resolver must not be pointed at a synthesising listener.

### Query Handling Flow

```
Client                  CoreDNS                TrustedPlatformPlugin        ZoneDAO
   |                       |                          |                        |
   | 1. DNS Query          |                          |                        |
   |---------------------->|                          |                        |
   |                       |                          |                        |
   |                       | 2. Route to plugin       |                        |
   |                       |------------------------->|                        |
   |                       |                          |                        |
   |                       |                          | 3. Validate query      |
   |                       |                          | (RFC 1035)             |
   |                       |                          |                        |
   |                       |                          | 4. Get zone            |
   |                       |                          |----------------------->|
   |                       |                          |                        |
   |                       |                          | 5. Zone data           |
   |                       |                          |<-----------------------|
   |                       |                          |                        |
   |                       |                          | 6. Security check      |
   |                       |                          | (internal/public)      |
   |                       |                          |                        |
   |                       |                          | 7. Parse records       |
   |                       |                          |                        |
   |                       | 8. DNS Response          |                        |
   |<----------------------|<-------------------------|                        |
```

## DNSSEC Architecture

### DNSSECService

`DNSSECService` (`pkg/dns/dnssec.go`) implements:

- Zone signing with KSK and ZSK
- NSEC/NSEC3 authenticated denial of existence
- Generation of a rollover key (`PrepareKeyRollover`), which no route or command calls
- Signature expiration management

### ZoneSigner

```
┌───────────────────────────────────────────────────────────────────────┐
│                         DNSSEC Zone Signing                           │
├───────────────────────────────────────────────────────────────────────┤
│                                                                       │
│   Step 1: Key Generation                                              │
│   ┌─────────────────────────────────────────────────────────────────┐ │
│   │  generateSigningKey ─▶ DNSSECKeyStore ─▶ DNSKEY Records         │ │
│   │  • KSK (Key Signing Key): flags=257, algorithm=13 (ECDSAP256)   │ │
│   │  • ZSK (Zone Signing Key): flags=256, algorithm=13              │ │
│   └─────────────────────────────────────────────────────────────────┘ │
│                                                                       │
│   Step 2: Record Signing                                              │
│   ┌─────────────────────────────────────────────────────────────────┐ │
│   │  For each RRset:                                                │ │
│   │  • Canonical ordering                                           │ │
│   │  • RRSIG generation (KSK for DNSKEY, ZSK for the rest)          │ │
│   │  • Signature validity period                                    │ │
│   └─────────────────────────────────────────────────────────────────┘ │
│                                                                       │
│   Step 3: Chain Generation                                            │
│   ┌─────────────────────────────────────────────────────────────────┐ │
│   │  NSEC/NSEC3:                                                    │ │
│   │  • Sorted zone records                                          │ │
│   │  • Next secure record chain                                     │ │
│   │  • Type bitmaps                                                 │ │
│   └─────────────────────────────────────────────────────────────────┘ │
│                                                                       │
│   Step 4: DS Record                                                   │
│   ┌─────────────────────────────────────────────────────────────────┐ │
│   │  DS = Digest(DNSKEY)                                            │ │
│   │  • Submitted to the parent zone by the operator                 │ │
│   │  • Establishes chain of trust                                   │ │
│   └─────────────────────────────────────────────────────────────────┘ │
│                                                                       │
└───────────────────────────────────────────────────────────────────────┘
```

### DNSSEC key generation

When a zone is signed and has no keys, `DNSSECService.SignZone` creates them.
`generateSigningKey` (`pkg/dns/dnssec.go`) asks the configured `DNSSECKeyStore`
for a KSK (`GenerateKSK`) and a ZSK (`GenerateZSK`), and each call returns the
DNSKEY record to publish. The interface is in `pkg/dns/dnssec_keystore.go`.

## Key Management Integration

platformd builds the DNSSEC service with `QuicBaaSKMSKeyStore`
(`App.newDNSService`, `pkg/app/app.go`), which creates and uses the keys through
the go-quicbaas KMS:

| Feature | Description |
|---------|-------------|
| Key hierarchy | One KSK and one ZSK per zone. The KSK signs the DNSKEY RRset, the ZSK signs every other RRset |
| Signing | The KMS makes each signature; the DNS service receives the public key and the signature |
| Algorithm | ECDSA P-256 (13) by default; the `dnssec` key configs or a zone's own `ksk` / `zsk` select another ([DNSSEC signing](engineering.md#dnssec-signing)) |
| Rollover | Not automated, and no route or command starts one ([DNSSEC key rollover](engineering.md#dnssec-key-rollover)) |

## Security Architecture

### Query Validation

All DNS queries undergo RFC 1035 validation:

- Maximum domain length (253 characters)
- Label length validation (1-63 characters)
- Character set validation of each label
- IP address rejection (forward lookups only)

### Internal vs Public Zone Separation

```
┌───────────────────────────────────────────────────────────────────────┐
│                       Zone Separation Security                        │
├───────────────────────────────────────────────────────────────────────┤
│                                                                       │
│   Public Server (Port 8053)                                           │
│   ┌─────────────────────────────────────────────────────────────────┐ │
│   │  • Serves only public zones (Internal=false)                    │ │
│   │  • Never answers from an internal zone                          │ │
│   │  • Logs such a query and passes it to the forwarders            │ │
│   └─────────────────────────────────────────────────────────────────┘ │
│                                                                       │
│   Internal Server (Port 9053)                                         │
│   ┌─────────────────────────────────────────────────────────────────┐ │
│   │  • Serves both internal and public zones                        │ │
│   │  • Forwards unknown queries to configured forwarders            │ │
│   └─────────────────────────────────────────────────────────────────┘ │
│                                                                       │
└───────────────────────────────────────────────────────────────────────┘
```

### Security Logging

Violations are logged with structured security entries:

```go
SecurityLogEntry{
    Category:        CategoryNetworkSecurity,
    Description:     "Ignoring public query for internal zone",
    Details:         qname,
    OffenderAddress: remoteAddr,
    Source:          SourceDNS,
    Severity:        SeverityHigh,
    Timestamp:       time.Now(),
}
```

### Access control

Zones are tenant-scoped: `authorizeZoneAccess` (`pkg/dns/service.go`) refuses a
zone another tenant owns with `ErrUnauthorizedZoneAccess`. The permission each
API operation needs is listed in [api.md](api.md). There is no per-record
permission.

## Configuration Reference

### Registration Policies

| Setting | Description |
|---------|-------------|
| `allow-registration` | Master switch for registration |
| `allow-external-registration` | Accept a name under a public (IANA) TLD outside the server's own zones |
| `allow-internal-registration` | Accept a name under any other TLD outside the server's own zones |

### Server Configuration

```yaml
dns:
  internal:
    port: 9053
    forwarders:
      - 203.0.113.1
    zone:
      name: "example.internal."
      internal: true
  public:
    port: 8053
    forwarders:
      - 8.8.8.8
      - 4.4.4.4
    zone:
      name: "example.com."
      internal: false
```

Every key is in [configuration.md](configuration.md).

### Macro Expansion

Configuration supports macro variables:

| Macro | Description |
|-------|-------------|
| `${PUBLIC_IPv4}` | Public IPv4 address |
| `${PUBLIC_IPv6}` | Public IPv6 address |
| `${PRIVATE_IPv4}` | Private IPv4 address |
| `${PRIVATE_IPv6}` | Private IPv6 address |
| `${PREFERRED_IP}` | The host's preferred IPv4 address |
| `${HOSTNAME}` | Local hostname |
| `${PUBLIC_DOMAIN}` | Public zone name |
| `${PRIVATE_DOMAIN}` | Private zone name |
| `${PUBLIC_FQDN}` | Full public FQDN |
| `${PRIVATE_FQDN}` | Full private FQDN |

## TLD Validation

The DNS module validates TLDs against the IANA registry:

- Fetches official TLD list from data.iana.org
- Caches TLDs in memory for fast lookup
- Distinguishes public TLDs from private extensions
- Selects the registration policy that applies to a name (see [Registration Policies](#registration-policies))
