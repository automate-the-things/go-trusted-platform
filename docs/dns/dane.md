# DANE/TLSA Records

> **Status: REFERENCE** · Last verified: 2026-12-23
> TLSA records the platform publishes for its own certificates (RFC 6698, RFC 7671), and the `dns.dane` keys that drive them.

## Overview

A TLSA record at `_<port>._tcp.<hostname>.` binds a TLS certificate to a name
(RFC 6698 §2). A client trusts it only if the zone is DNSSEC-signed and it
validates the chain, so DANE needs [DNSSEC](dnssec.md) on the zone.

```
_443._tcp.www.example.com. IN TLSA <usage> <selector> <matching-type> <data>
```

| Field | Values (RFC 6698 §2.1) |
|-------|------------------------|
| Usage | 0 PKIX-TA, 1 PKIX-EE, 2 DANE-TA, 3 DANE-EE |
| Selector | 0 full certificate, 1 SubjectPublicKeyInfo |
| Matching type | 0 exact, 1 SHA-256, 2 SHA-512 |

The record's YAML fields are in [records.md](records.md#tlsa-record).

## Configuration

```yaml
dns:
  dane:
    enabled: true
    auto-generate: true
    default-port: 443
    ttl: 3600
    default-usage: 3
    default-selector: 1
    default-matching-type: 1
    publish-dane-ee: false
    rollover-ttl: 0          # 0 = 2 x ttl
```

Every key and its type is in [configuration.md](configuration.md#dane).
`key-reuse` is parsed but has no effect: the only reader is
`RolloverManager` (`pkg/bootstrap/rollover.go`), which nothing constructs.

## What publishes TLSA records

An operator can add a TLSA record with
`platformctl dns record add --type tlsa` ([cli.md](cli.md)) or through the API
(`Service.AddRecord` takes the RDATA `usage selector matching-type data`,
RFC 6698 §2.2). The platform's own TLSA records come from a zone's configured
`tlsa:` list or from one of these paths, all gated on `dane.enabled`:

| Trigger | Code | Records |
|---------|------|---------|
| Webservice certificate issued, with `auto-generate` | `publishDANETLSA` (`pkg/app/app.go`) | DANE-TA (usage 2) from the platform intermediate CA, or the root when there is no intermediate; plus DANE-EE (usage 3) from the leaf when `publish-dane-ee` is set |
| Certificate issued by the platform ACME server, with `auto-generate` | `NewTLSAGenerationHook` (`pkg/webservice/v1/registry.go`) | One record for the leaf, with the configured usage |
| BMC enrolled, when the enrollment asks for DANE publication | `App.EnrollBMC` (`pkg/app/bmc_enroll.go`) | As for a webservice certificate |
| BMC certificate renewed | `buildBMCRenewalHooks` (`pkg/app/bmc_cert_init.go`) | On issue: a DANE-EE record for the new certificate at `rollover-ttl` (pre-publish); once deployed: the DANE-TA (and optional DANE-EE) set, port 443, internal zone |
| Web certificate of an enrolled BMC replaced by an uploaded one | `bmcCertTrust.BeforeReplace` (`pkg/app/bmc_cert_trust.go`) | A DANE-EE record for the new certificate at `rollover-ttl`, port 443, internal zone; the replacement is aborted if this fails |
| BMC factory certificate restored | `App.RestoreBMC` (`pkg/app/bmc_restore.go`) | The host's TLSA records deleted |
| go-quicbaas SDK publisher | `DANEPublisherAdapter` (`pkg/storage/quicbaas/dane_publisher_adapter.go`) | Records the SDK asks to publish, written through the same publisher |

The `DANEPublisher` paths (`pkg/bootstrap/dane_publisher.go`) name the record
`_<port>._tcp.<hostname>.` with the port from `default-port` (443 when 0) and
the hostname from the certificate CN. For webservice certificates the zone is
the configured internal or public zone the hostname falls under, else the
hostname's parent when such a zone exists (`resolveDANEZone`,
`pkg/app/app.go`); BMC paths use the internal zone. Selector and matching
type come from `default-selector` and `default-matching-type`. They write
through `Service.AddTLSARecord`, which signs the zone when DNSSEC is enabled.
Their TTL is `ttl` as configured, so `ttl: 0` publishes records with TTL 0.

The ACME hook differs. It writes to the internal zone (the public zone when
there is none) whatever the hostname, and falls back to the first DNS SAN when
the CN is empty. A 0 in the configuration becomes usage 3, selector 1, matching
type 1, port 443 or TTL 3600. It always hashes the certificate's
SubjectPublicKeyInfo with SHA-256, so keep `default-selector: 1` and
`default-matching-type: 1` when it is in use. It never fails issuance: an error
is logged and the certificate is still returned.

## Rollover

With DANE-TA (usage 2), renewing a leaf under the same CA leaves the record
valid; only a CA change needs a new record. For DANE-EE, a BMC renewal or an
uploaded BMC certificate publishes the new record before the certificate is
deployed (RFC 7671 §8.1), at `rollover-ttl`, or 2 x `ttl` when that is 0. The
webservice and ACME paths publish after issuance and have no pre-publish step.

The earlier DANE-EE record is not removed when the certificate is replaced. It
stays in the zone until it is deleted
(`platformctl dns record`, [cli.md](cli.md)) or the BMC's factory certificate
is restored.

## Checking a record

```bash
# The record
dig TLSA _443._tcp.www.example.com @127.0.0.1 -p 8053

# SHA-256 of the certificate's SPKI (selector 1, matching type 1)
openssl x509 -in cert.pem -pubkey -noout | \
  openssl pkey -pubin -outform DER | openssl sha256
```

The server does not attach signatures to a TLSA answer; see
[Signatures in answers](dnssec.md#signatures-in-answers). The zone's TLSA
records are also listed by
`GET /api/v1/dns/zones/{zone}/records?type=TLSA` ([api.md](api.md)).

## Related Documentation

- [DNSSEC](dnssec.md) — the signatures DANE depends on
- [Configuration](configuration.md#dane) — the `dns.dane` keys
- [Records](records.md#tlsa-record) — TLSA record fields
- [BMC user guide](../bmc/user.md) — BMC certificates
- [RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698) · [RFC 7671](https://datatracker.ietf.org/doc/html/rfc7671)
