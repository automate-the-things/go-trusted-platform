# DNS Zone Management

> **Status: REFERENCE** · Last verified: 2026-12-23
> The zone model and zone management.

## Overview

The Trusted Platform DNS service provides authoritative DNS for internal and public zones. Zones define the namespace boundaries and contain all DNS records for a domain. The platform supports running separate internal and public DNS servers, each with their own zone configuration, forwarders, and security policies.

## Zone Types

### Internal Zones

An internal zone has `internal: true`. The internal listener answers it; the
public listener does not. It normally uses a TLD that is not in the IANA root
list:

| TLD | Use Case |
|-----|----------|
| `.internal` | Reserved by ICANN for private use |
| `.local` | Used by mDNS (RFC 6762); may conflict with it |
| `.lan` | Common private network TLD |
| `.corp` | Corporate internal networks |

### Public Zones

A public zone has `internal: false`, and the public listener answers it.
Resolvers on the internet find it only when the parent zone delegates the
domain to your name servers.

### Listeners and Registration Checks

| Property | Internal Zone | Public Zone |
|----------|---------------|-------------|
| Configuration key | `dns.internal` | `dns.public` |
| Default port | 9053 (`DefaultInternalPort`) | 8053 (`DefaultPublicPort`) |
| Address accepted by `Register` | RFC 1918 IPv4 only | Any address outside RFC 1918 |
| TLD accepted by `Register` | Not in the IANA root list | In the IANA root list (`IsTLD`) |

`Service.Register` makes the address and TLD checks for names under the two
configured zones. Creating a zone or adding a record through the CLI, REST or
gRPC does not make them.

Both kinds of zone are signed when DNSSEC is enabled
([dnssec.md](dnssec.md#configuration)).

## Zone Structure

### Zone Entity Fields

```go
type Zone struct {
    ID          uint64    // Unique zone identifier (hash of zone name)
    Name        string    // Zone name with trailing dot (e.g., "example.internal.")
    TenantID    string    // Tenant that owns this zone (multi-tenant isolation)
    TTL         uint32    // Default TTL for records in seconds
    KSK         *common.KeyConfig // Per-zone key-signing key override (optional)
    ZSK         *common.KeyConfig // Per-zone zone-signing key override (optional)
    RecordSet   RecordSet // All DNS records in the zone
    Description string    // Human-readable zone description
    Internal    bool      // True for internal zones, false for public
    CreatedAt   time.Time
    UpdatedAt   time.Time

    // Template address records held back because no public address is configured
    PendingAddressRecords []string
}
```

| Field | Description | Required |
|-------|-------------|----------|
| `id` | Hash of the zone name; leave it out of the configuration, because the lookups use the hash | Auto |
| `name` | FQDN with trailing dot | Yes |
| `tenant_id` | Tenant that owns the zone; the DNS service fills it in | Auto |
| `ttl` | Default TTL in seconds | Yes |
| `ksk`, `zsk` | Per-zone DNSSEC key overrides; absent means the `dnssec:` defaults | No |
| `records` | SOA, NS, A, AAAA, CAA, CNAME, MX, TXT, SRV, TLSA, DNSKEY, DS, RRSIG, NSEC, NSEC3, NSEC3PARAM | Yes |
| `description` | Zone description | No |
| `internal` | Internal zone flag; `false` when absent | No |
| `pending_address_records` | `A/<name>` and `AAAA/<name>` entries for template records held back; see [Macro Expansion](#macro-expansion) | Auto |

### Zone Ownership

Each zone is owned by a specific tenant. The `TenantID` field provides multi-tenant isolation:

```go
// IsOwnedBy checks if the zone belongs to the specified tenant
func (z *Zone) IsOwnedBy(tenantID string) bool {
    return z.TenantID == tenantID
}
```

- Zones are assigned the DNS service's own TenantID on creation (the tenant the
  daemon configured it with; the caller's tenant is not consulted)
- Zone reads and modifications refuse a zone another tenant owns
  (`Service.authorizeZoneAccess`, `ErrUnauthorizedZoneAccess`)
- DNSSEC key IDs are tenant-scoped: `dnssec_{tenantID}_{zoneName}_{keyType}`

### SOA Record Requirements

Every zone must have exactly one SOA (Start of Authority) record.

```yaml
soa:
  name: "example.internal."
  mname: "ns1.example.internal."      # Primary nameserver
  rname: "hostmaster.example.internal." # Admin email (@ replaced with .)
  serial: 1                            # Zone serial number
  refresh: 86400                       # Seconds before refresh
  retry: 7200                          # Seconds before retry
  expire: 86400                        # Seconds before expiration
  min_ttl: 3600                        # Minimum TTL for negative caching
  ttl: 3600                            # SOA record TTL
```

The config loader reads `min_ttl`, the `mapstructure` tag of
`SOARecord.MinimumTTL`; a `min-ttl:` key is silently ignored.

### NS Record Configuration

NS records at the zone's own name list its name servers:

```yaml
ns:
  - name: "example.internal."
    value: "ns1.example.internal."
    ttl: 3600
  - name: "example.internal."
    value: "ns2.example.internal."
    ttl: 3600
```

## Zone Operations

### Creating Zones Programmatically

```go
import (
    "context"
    "github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
    "github.com/jeremyhahn/go-trusted-platform/pkg/util"
)

// Create zone entity
zone := &entities.Zone{
    ID:          util.NewID([]byte("myzone.internal.")),
    Name:        "myzone.internal.",
    TTL:         3600,
    Internal:    true,
    Description: "My internal zone",
    RecordSet: entities.RecordSet{
        SOARecord: entities.SOARecord{
            Name:       "myzone.internal.",
            MName:      "ns1.myzone.internal.",
            RName:      "hostmaster.myzone.internal.",
            Serial:     1,
            Refresh:    86400,
            Retry:      7200,
            Expire:     86400,
            MinimumTTL: 3600,
            TTL:        3600,
        },
        NSRecords: []*entities.NSRecord{
            {Name: "myzone.internal.", Value: "ns1.myzone.internal.", TTL: 3600},
        },
        ARecords: []*entities.ARecord{
            {Name: "ns1", Value: "192.0.2.10", TTL: 3600},
        },
    },
}

// Save via service
err := dnsService.Save(ctx, zone)
```

### Loading Default Zones from Config

At startup the service stores the zones under `dns.internal.zone` and
`dns.public.zone` when they are not stored yet. After that the stored zone is
used, and later changes to its records in the configuration are not applied.

### Zone Registration Flow

`Service.Register` adds an address record for a host name:

1. `allow-registration` must be true (`ErrRegistrationDisabled`).
2. The address must parse (`ErrInvalidIPAddress`).
3. The name is split at its registrable domain, for example `example.com`
   (`ParseDomainName`, `ErrParsingDomainName`). The label directly below it, if
   more labels follow to the left, belongs to the zone: `myhost.example.com` is
   `myhost` in `example.com.`, and `a.b.example.com` is `a` in
   `b.example.com.`.
4. A name under a configured zone must pass the address and TLD checks in
   [Listeners and Registration Checks](#listeners-and-registration-checks).
5. For any other name, `allow-external-registration` (IANA TLD) or
   `allow-internal-registration` (other TLD) must be true.
6. When the zone from step 3 is a configured zone, an A or AAAA record is added
   to it. Otherwise a new zone is created with an SOA, an NS record and address
   records for the apex, `ns1` and the host. `ErrZoneAlreadyExists` is returned
   when that zone is already stored.
7. The zone is signed when DNSSEC is enabled, and saved.

A zone that `Register` creates is always an internal zone. The returned zone is
nil on success, so read it with `Service.Zone`:

```go
if _, err := dnsService.Register(ctx, "myhost.example.com", "203.0.113.10"); err != nil {
    return err
}
zone, err := dnsService.Zone(ctx, "example.com")
```

### Zone Persistence

Zones are stored in the platform database through go-quicbaas, keyed by the
zone ID.

## Configuration Examples

### Internal Zone YAML

```yaml
dns:
  allow-registration: true
  allow-internal-registration: true

  internal:
    port: 9053
    forwarders:
      - "192.0.2.1"
      - "198.51.100.1"
    zone:
      name: "example.internal."
      ttl: 3600
      description: "Internal zone for example.internal"
      internal: true
      records:
        soa:
          name: "example.internal."
          mname: "ns1.example.internal."
          rname: "hostmaster.example.internal."
          serial: 1
          refresh: 86400
          retry: 7200
          expire: 86400
          min_ttl: 3600
          ttl: 3600
        ns:
          - name: "example.internal."
            value: "ns1.example.internal."
            ttl: 3600
          - name: "example.internal."
            value: "ns2.example.internal."
            ttl: 3600
        a:
          - name: "ns1"
            value: "${PRIVATE_IPv4}"
            ttl: 3600
          - name: "ns2"
            value: "198.51.100.1"
            ttl: 3600
          - name: "${HOSTNAME}"
            value: "${PRIVATE_IPv4}"
            ttl: 3600
        cname:
          - name: "www"
            value: "example.internal."
            ttl: 3600
```

### Public Zone YAML

```yaml
dns:
  allow-registration: true
  allow-external-registration: true

  public:
    port: 8053
    forwarders:
      - "4.4.4.4"
      - "8.8.8.8"
    zone:
      name: "example.com."
      ttl: 3600
      description: "Public zone for example.com"
      internal: false
      records:
        soa:
          name: "example.com."
          mname: "ns1.example.com."
          rname: "hostmaster.example.com."
          serial: 1
          refresh: 86400
          retry: 7200
          expire: 86400
          min_ttl: 3600
          ttl: 3600
        ns:
          - name: "example.com."
            value: "ns1.example.com."
            ttl: 3600
          - name: "example.com."
            value: "ns2.example.com."
            ttl: 3600
        a:
          - name: "ns1"
            value: "${PUBLIC_IPv4}"
            ttl: 3600
          - name: "ns2"
            value: "${PUBLIC_IPv4}"
            ttl: 3600
          - name: "mail"
            value: "${PUBLIC_IPv4}"
            ttl: 3600
        cname:
          - name: "www"
            value: "example.com."
            ttl: 3600
        mx:
          - name: "example.com."
            value: "mail.example.com."
            priority: 10
            ttl: 3600
        txt:
          - name: "example.com."
            value: "v=spf1 mx -all"
            ttl: 3600
```

### Macro Expansion

Macros (`pkg/dns/macros.go`) are expanded once, when a configured zone is first
stored. They work in the owner name and the value of A, AAAA, CNAME, MX, NS and
TXT records, and in the owner name and target of SRV records. SOA, CAA and TLSA
records are not expanded. An unknown macro becomes an empty string.

| Macro | Description | Example |
|-------|-------------|---------|
| `${PUBLIC_IPv4}`, `${PUBLIC_IPv6}` | Public address | `203.0.113.10` |
| `${PRIVATE_IPv4}`, `${PRIVATE_IPv6}` | Private address | `192.0.2.10` |
| `${PREFERRED_IP}` | The host's preferred IPv4 address (`util.PreferredIPv4`) | `192.0.2.10` |
| `${HOSTNAME}` | System hostname | `server01` |
| `${PUBLIC_DOMAIN}`, `${PRIVATE_DOMAIN}`, `${PUBLIC_FQDN}`, `${PRIVATE_FQDN}` | Domain names | `example.com` |

The domain and FQDN macros are set only when that server (`dns.public`,
`dns.internal`) is configured. If the local hostname cannot be read, DNS
startup fails with `ErrHostnameLookup`.

An A or AAAA record whose address is empty after expansion is held back, not
served. This happens to a `${PUBLIC_IPv4}` record when no public address is
configured. The record is added at a later start, once the address is
configured, unless you have set or deleted that name in the meantime.

```yaml
a:
  - name: "ns1"
    value: "${PUBLIC_IPv4}"
    ttl: 3600
  - name: "${HOSTNAME}"      # Creates record for this host
    value: "${PRIVATE_IPv4}"
    ttl: 3600
```

## Managing Zones

`platformctl dns zone` and `platformctl dns record` ([cli.md](cli.md)) manage
zones and records. REST `/api/v1/dns/zones` and gRPC `DNSService` offer the same
operations; host registration is `POST /api/v1/dns/register`.
[api-reference-rest.md](api-reference-rest.md) has the request bodies.

## Error Handling

| Error | Description |
|-------|-------------|
| `ErrZoneAlreadyExists` | Zone with this name already exists |
| `ErrZoneNotFound` | Requested zone does not exist |
| `ErrUnauthorizedZoneAccess` | The zone belongs to another tenant |
| `ErrParsingDomainName` | Failed to parse FQDN |
| `ErrInvalidIPAddress` | IP address format is invalid |
| `ErrInvalidPrivateIP` | `Register`: an RFC 1918 address is required under the internal zone |
| `ErrInvalidPublicIP` | `Register`: an RFC 1918 address is refused under the public zone |
| `ErrInvalidPrivateTLD` | `Register`: the internal zone has an IANA TLD |
| `ErrInvalidPublicTLD` | `Register`: the public zone does not have an IANA TLD |
| `ErrRegistrationDisabled` | Zone registration is disabled |
| `ErrExternalRegistrationDisabled` | External zone registration disabled |
| `ErrInternalRegistrationDisabled` | Internal zone registration disabled |

## See Also

- [DNS Records](records.md) - Record type reference
- [Platform Configuration](configuration.md) - Full configuration reference
- [KMS Documentation](../kms/architecture.md) - Key management integration
