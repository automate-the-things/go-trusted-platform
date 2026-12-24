# Trusted Platform DNS

> **Status: REFERENCE** · Last verified: 2026-12-23
> Overview of the authoritative DNS subsystem in `pkg/dns/` and its documents.

## Overview

platformd serves authoritative DNS with CoreDNS from two listeners, one for internal and one for public zones. Zones are kept in the platform datastore, can be signed with DNSSEC, and are managed through the platform API and `platformctl dns`.

## Key Features

| Feature | Description |
|---------|-------------|
| **Dual-Zone Architecture** | Separate internal and public DNS servers with zone isolation |
| **CoreDNS-Based** | Built on CoreDNS with custom TrustedPlatform plugin |
| **Zone Persistence** | Zone data stored in the platform's go-quicbaas datastore |
| **Registration** | A host registers its name and address; off by default |
| **Macro Expansion** | Configuration macros for dynamic IP and hostname resolution |
| **Query Validation** | Query names checked for length and characters (RFC 1035) |
| **Security Logging** | Security events logged for internal zone query violations |
| **Forwarding Support** | Configurable upstream DNS forwarders per listener |

## Where it runs

| Aspect | Decision |
|--------|----------|
| Binary | Built into `platformd`; there is no separate DNS binary |
| Activation | Configure an `internal` or `public` server in the `dns` section of the platform config |
| Implementation | CoreDNS with custom TrustedPlatform plugin |

The reasons for this design are in [architecture.md](architecture.md).

## Quick Start

### Enable DNS

```yaml
# config.yaml
dns:
  allow-registration: true
  allow-external-registration: false
  allow-internal-registration: true
  default-ttl: 3600
  private-ipv4: "192.0.2.100"
  public-ipv4: "203.0.113.50"

  internal:
    port: 9053
    forwarders:
      - "192.0.2.1"
    zone:
      name: "example.internal."
      ttl: 3600
      description: "Internal zone"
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
        a:
          - name: "ns1"
            value: "${PRIVATE_IPv4}"
            ttl: 3600
          - name: "${HOSTNAME}"
            value: "${PRIVATE_IPv4}"
            ttl: 3600

  public:
    port: 8053
    forwarders:
      - "8.8.8.8"
      - "8.8.4.4"
    zone:
      name: "example.com."
      ttl: 3600
      description: "Public zone"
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
        a:
          - name: "ns1"
            value: "${PUBLIC_IPv4}"
            ttl: 3600
          - name: "www"
            value: "${PUBLIC_IPv4}"
            ttl: 3600
```

### Query the DNS Server

```bash
# Query internal zone
dig @localhost -p 9053 ns1.example.internal A

# Query public zone
dig @localhost -p 8053 www.example.com A

# Query SOA record
dig @localhost -p 9053 example.internal SOA
```

### Register a Device

Devices register with `platformctl dns register <fqdn> <ip>` ([cli.md](cli.md))
or through the REST API, with a bearer token that has the permission
([api.md](api.md)):

```bash
curl -X POST https://localhost:8443/api/v1/dns/register \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"fqdn": "newhost.example.internal", "ip": "192.0.2.50"}'
```

## Architecture Overview

The DNS subsystem is built around three core components:

```
┌───────────────────┐     ┌───────────────────┐     ┌───────────────────┐
│   CoreDNS with    │     │  TrustedPlatform  │     │     Platform      │
│  TrustedPlatform  │────▶│   DNS Service     │────▶│    Datastore      │
│      Plugin       │     │                   │     │                   │
└─────────┬─────────┘     └─────────┬─────────┘     └───────────────────┘
          │                         │
          ▼                         ▼
┌───────────────────┐     ┌───────────────────┐
│  Internal Server  │     │   Public Server   │
│    Port 9053      │     │    Port 8053      │
└───────────────────┘     └───────────────────┘
```

**CoreDNS Plugin Integration**: Custom `trustedPlatform` plugin handles query processing, zone lookup, and security enforcement.

**DNS Service Layer**: Manages zone operations, device registration, and record management through the ZoneDAO abstraction.

**Datastore Persistence**: Zones are persisted in the platform's go-quicbaas datastore.

For detailed architecture information, see [architecture.md](architecture.md).

## Supported Record Types

| Record Type | Description |
|-------------|-------------|
| **A** | IPv4 address mapping |
| **AAAA** | IPv6 address mapping |
| **CNAME** | Canonical name alias |
| **MX** | Mail exchange server |
| **NS** | Name server delegation |
| **SOA** | Start of Authority |
| **SRV** | Service location |
| **TXT** | Text records (SPF, DKIM, etc.) |
| **CAA** | Certificate Authority Authorization |
| **TLSA** | DANE certificate pinning |
| **DNSKEY** | DNSSEC public key |
| **DS** | Delegation signer |
| **RRSIG** | Resource record signature |
| **NSEC** | Authenticated denial of existence |
| **NSEC3** | Hashed authenticated denial of existence |
| **NSEC3PARAM** | NSEC3 parameters of the zone |

The server answers all of these. The API writes A, AAAA, CNAME, MX, TXT, NS,
SRV, CAA and TLSA records; signing writes the DNSSEC records
([records.md](records.md)).

## Configuration Macros

The DNS subsystem supports dynamic macro expansion in zone configurations:

| Macro | Description |
|-------|-------------|
| `${PUBLIC_IPv4}` | Public IPv4 address from config |
| `${PUBLIC_IPv6}` | Public IPv6 address from config |
| `${PRIVATE_IPv4}` | Private IPv4 address from config, or the detected one |
| `${PRIVATE_IPv6}` | Private IPv6 address from config, or the detected one |
| `${HOSTNAME}` | Local system hostname |
| `${PUBLIC_DOMAIN}` | Public zone name |
| `${PRIVATE_DOMAIN}` | Private zone name |
| `${PUBLIC_FQDN}` | Hostname + public domain |
| `${PRIVATE_FQDN}` | Hostname + private domain |
| `${PREFERRED_IP}` | System preferred IPv4 address |

## Documentation

| Document | Description |
|----------|-------------|
| [Architecture](architecture.md) | System architecture and component design |
| [Engineering](engineering.md) | Package layout, invariants and tests |
| [User guide](user.md) | Using the DNS service: zones, records, DNSSEC, DNS64 |
| [Zones](zones.md) | Zone management and configuration |
| [Records](records.md) | DNS record types and management |
| [Resolution](resolution.md) | Query resolution and forwarding |
| [DNSSEC](dnssec.md) | DNSSEC signing and validation |
| [DNSSEC Rollover](dnssec-rollover.md) | Key rollover: not implemented; what the code does with zone keys |
| [DANE/TLSA](dane.md) | DANE certificate pinning and TLSA records |
| [Dynamic DNS](dynamic-dns.md) | RFC 2136 UPDATE: not implemented; how records change today |
| [DoT/DoH](dot-doh.md) | DNS over TLS/HTTPS: not implemented |
| [Zone Transfer](zone-transfer.md) | Outbound AXFR to TSIG-authenticated secondaries |
| [ACME Integration](acme-integration.md) | DNS-01 challenge support |
| [Configuration](configuration.md) | Complete configuration reference |
| [CLI](cli.md) | `platformctl dns` verbs and flags |
| [Security](security.md) | Security model and best practices |
| [Operations](operations.md) | Operations, monitoring, and capacity planning |
| [API](api.md) | Every operation on every transport |
| [API Reference](api-reference.md) | Requests and responses for REST, gRPC, MCP, QUIC and the Unix socket |
| [Troubleshooting](troubleshooting.md) | Common issues and solutions |

## Integration with Platform Components

| Component | Integration |
|-----------|-------------|
| **KMS** | DNSSEC keys in the go-quicbaas KMS software store ([security.md](security.md)) |
| **ACME** | dns-01 TXT records for BMC certificates; dns-01 verification in the ACME server ([acme-integration.md](acme-integration.md)) |
| **IAM** | Permissions on the zone, record and registration operations ([api.md](api.md)) |
| **Datastore** | Persistent storage for zones and records |

## Security Model

### Zone Isolation

- **Internal zones** are only accessible via the internal DNS server
- **Public queries** for internal zones are never answered from the zone; they go to the public server's forwarders
- Each such query is logged as a security event

### Query Validation

- RFC 1035 compliant query validation
- Maximum domain length enforcement (253 characters)
- Label length validation (63 characters max)
- Invalid character rejection

### Access Control

- Zone registration can be enabled/disabled globally
- Separate switches for names under public (IANA) TLDs and all other names
- A name registered in the internal server's zone needs a private IP address
- A name registered in the public server's zone needs a public IP address

## Feature status

| Feature | Status | Description |
|---------|--------|-------------|
| DNSSEC Signing | Implemented | One KSK and one ZSK per zone, in the go-quicbaas KMS ([dnssec.md](dnssec.md)) |
| Dynamic DNS (RFC 2136) | Not implemented | No UPDATE server or client ([dynamic-dns.md](dynamic-dns.md)) |
| DNS-01 ACME Challenges | Implemented | TXT records for BMC certificates; verification in the ACME server ([acme-integration.md](acme-integration.md)) |
| Key Rollover Automation | Not implemented | No scheduler, API route or CLI verb ([dnssec-rollover.md](dnssec-rollover.md)) |
| DANE/TLSA | Implemented | TLSA records for platform certificates ([dane.md](dane.md)) |
| CAA Records | Implemented | Certificate Authority Authorization |
| Zone Transfer (AXFR) | Implemented | Outbound AXFR to TSIG-authenticated secondaries; IXFR is answered as a full AXFR ([zone-transfer.md](zone-transfer.md)) |
| Response Rate Limiting | Not implemented | |
| DNS-over-TLS | Not implemented | No DoT listener ([dot-doh.md](dot-doh.md)) |
| DNS-over-HTTPS | Not implemented | No DoH endpoint ([dot-doh.md](dot-doh.md)) |

## See Also

- [KMS Documentation](../kms/architecture.md)
- [TPM Documentation](../tpm/README.md)
- [IAM Documentation](../iam/architecture.md)
- [ACME Documentation](../ca/acme.md)
- [Platform Architecture](../daemon/architecture.md)
