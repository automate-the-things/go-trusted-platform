# DNS — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/dns/` · Last verified: 2026-08-18
> Conflicts with this document are defects. Fix them here first.
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md).

---

## 1. Package layout

| File / dir | Holds |
|---|---|
| `service.go`, `types.go`, `config.go` | The service façade, types, configuration |
| `resolver.go`, `resolver_errors.go` | Resolution and forwarding |
| `dnssec.go`, `dnssec_errors.go` | Zone signing and DNSSEC status |
| `dnssec_keystore.go`, `dnssec_keystore_sdk.go`, `dnssec_keystore_quicbaas.go` | DNSSEC key storage, three backends |
| `datastore.go`, `dao/`, `entities/` | Persistence — DAO/entity, not raw KV |
| `corefile.go`, `plugin.go`, `parser.go` | CoreDNS integration |
| `axfr.go` | Zone transfer |
| `dns64.go` | DNS64 configuration and RFC 7050 discovery ([DNS64](#6a-dns64)) |
| `owner.go` | Owner-name resolution and matching |
| `resolve.go` | The API's resolve operation |
| `record_kinds.go`, `record_validate.go` | Record type handling and record checks for the API |
| `errors.go` | Typed errors that wrap the package's sentinels |
| `zonesubdomains.go`, `tld.go`, `macros.go` | Zone naming and expansion |
| `attestation/` | Attestation-aware DNS records |
| `mocks/` | Test doubles |

## 2. Exported surface

### Record constructors

One per record type, all in `entities`-facing form:
`NewARecord`, `NewAAAARecord`, `NewCNAMERecord`, `NewMXRecord`, `NewNSRecord`,
`NewSOARecord`, `NewSRVRecord`, `NewTXTRecord`, `NewCAARecord`,
`NewTLSARecord`, `NewDNSKEYRecord`, `NewDSRecord`, `NewRRSIGRecord`.

`ErrRecordTypeNotSupported` is a sentinel (`errors.New`) returned for anything
outside that set. Adding a record type means adding a constructor **and** a
parser case; adding only one produces a type that can be stored and not read, or
read and not stored.

### Service

```go
func NewService(params *Params) (*Service, error)
func NewDatastore(storage quicbaas.Storage, logger *logging.Logger) *Datastore
```

`NewService` takes a `*Params` struct rather than functional options — the one
place in this feature that diverges from the portfolio option pattern.

### DNSSEC service and key stores — three backends

```go
NewDNSSECServiceWithKeyStore(config *DNSSECConfig, logger *logging.Logger, keyStore DNSSECKeyStore) (*DNSSECService, error)
NewDNSSECServiceWithXKMS(config *DNSSECConfig, logger *logging.Logger, adapter *xkmsadapter.Adapter) (*DNSSECService, error)
NewDNSSECServiceWithXKMSAndBackend(config *DNSSECConfig, logger *logging.Logger, adapter *xkmsadapter.Adapter, backend string) (*DNSSECService, error)
```

Key stores: `NewXKMSKeyStore`, `NewXKMSKeyStoreWithBackend`,
`NewQuicBaaSKMSKeyStore`, `NewSDKKeyStore`, `NewSDKKeyStoreWithBackend`, plus
`NewMockKeyStore` for tests.

### CoreDNS

```go
func NewCorefile(port int) string
func NewCorefileWithForwarders(port int, forwarders []string) string
func NewCorefileForServer(server string, port int, forwarders []string, dns64 *DNS64Config) string
```

These generate a Corefile; they do not read one. The platform is the authority
for zone content, and the Corefile is derived.

All three render through one unexported `corefileBlock`, so a directive added
for one listener cannot go missing on the other. `NewCorefileForServer` is what
`dns.Run` calls; the first two remain for callers that have no DNS64 section.

An empty forwarder list renders no `forward` directive: `forward .` with no
upstream is a CoreDNS setup error.

## 3. DNSSEC key source and zone ownership

### 3.1 The quicbaas DNSSEC key store publishes the KMS key

`QuicBaaSKMSKeyStore.generateKey` (`pkg/dns/dnssec_keystore_quicbaas.go`)
fetches the public half of the generated key from the KMS (`GetPublicKey`,
DER SubjectPublicKeyInfo) and builds the DNSKEY from that, so the published
DNSKEY matches the KMS key that signs. The DNSKEY is built
before the key metadata is stored, and any failure after the KMS key exists
deletes it; a failed delete is reported as `CleanupError`.

### 3.2 Domain ownership verification is not implemented

A comment in `Service.Register` (`pkg/dns/service.go`):

> *"DEFERRED: Domain ownership verification not yet implemented. Blocked by: IAM
> domain ownership model."*

Zone registration currently checks only that the zone does not already exist
(`ErrZoneAlreadyExists`). Nothing verifies that the requester is entitled to the
name. Combined with `allow-registration`, `allow-internal-registration` and
`allow-external-registration` in the configuration, this means **enabling
external registration on an authoritative server lets a caller claim any zone
name that is not already taken.**

The blocker is real — it needs the IAM domain-ownership model — but the gap is
live now and belongs in the deployment decision, not only in the backlog.

## 4. Configuration

`pkg/dns/config.go`. YAML keys use hyphens.

**Built-in zones (`DefaultConfig`) are placeholders.** The public zone is
`example.com.` and the internal zone `example.internal.` (RFC 2606 names; the
internal zone takes a `.internal` name because `Register` refuses a public TLD in
the internal zone with `ErrInvalidPrivateTLD`). Neither is a usable deployment
value, and the build carries no default domain either (the Makefile's `DOMAIN`
is unset): a deployment names its own zones.

**Registration gates — the three that decide exposure:**

| Key | Meaning |
|---|---|
| `allow-registration` | Master switch for dynamic registration |
| `allow-internal-registration` | Registration from internal zones |
| `allow-external-registration` | Registration from outside |

Read §3.2 before setting `allow-external-registration`.

**Servers:** `internal` and `public`, each with `port`, `forwarders` and `zone`.

**Records and lookups:** `default-ttl` (3600 when unset), `resolver`,
`zone-subdomains`.

**Zone transfer (`transfer:`)**: `enabled`, `tsig-keys` (each `name`,
`algorithm`, `secret`). See [Zone transfer (AXFR)](#zone-transfer-axfr).

**Addressing:** `private-ipv4`, `private-ipv6`, `public-ipv4`, `public-ipv6`.

**DNS64 (`dns64:`)**: `enabled`, `prefix`, `translate-all`, `allow-ipv4`,
`servers`. See §6a.

**DNSSEC (`dnssec:`)**: `enabled`, `default-key`, `ksk` and `zsk` (each `key`,
`lifetime`, `ttl`), `signature-expiry`, `nsec-mode`, `nsec3-iterations`,
`nsec3-salt`.

`DNSSECConfig.Validate()` is called from `dns.Run` before the server starts, and
again from each `NewDNSSECService*` constructor for a config that reaches the
service by another route. With DNSSEC enabled it refuses a `ksk` or `zsk`
`lifetime` that is not a positive duration (`365d`, `720h`) with
`ErrInvalidKeyLifetime`; `DNSSECKeyConfig.LifetimeDuration` returns the value,
but nothing schedules a rollover from it yet. It refuses `nsec-mode: nsec3` under FIPS activation
with `ErrFIPSNSEC3Unsupported` — RFC 5155 defines only a SHA-1 NSEC3 hash, which
`crypto/sha1` refuses by panicking under `fips140=only`. The check is a runtime
one, not build-tagged ([FIPS mode](../fips/architecture.md)). `validateForMode`
takes the mode as a parameter so both states are testable from one binary —
GODEBUG is fixed before `main`. See [DNSSEC signing](#dnssec-signing) for the operator-facing
consequence.

`TestSignZone_NSEC3Mode` lives in `dnssec_nsec3_test.go` behind `//go:build
!fips`: NSEC3 signing cannot be exercised in a FIPS build, so the test is
excluded there rather than weakened to run in both.

**DANE (`dane:`)**: `enabled`, `auto-generate`, `default-port`, `ttl`,
`default-usage`, `default-selector`, `default-matching-type`,
`publish-dane-ee`, `key-reuse`, `rollover-ttl`. See
[DANE and TLSA records](#dane-and-tlsa-records).

**Attestation (`attestation:`)**: `enabled`, `required`, `max-age`,
`default-pcr-policy`, `fallback`, `pcr-policies` (each `description` and
`pcrs`, a list of `index`, `description`, `any`, `expected`). These keys have
no effect today; see [Attestation-gated updates](#attestation-gated-updates).

### Configuration errors

`ErrNoResolverServers`, `ErrInvalidResolverPort`, `ErrInvalidResolverAddress`,
`ErrZoneSubdomainsNoInternalServer`, `ErrZoneSubdomainsNoNetworkZones`,
`ErrInvalidDNS64Prefix`, `ErrInvalidDNS64Server`, `ErrDNS64ServerNotConfigured`.

The two `ErrZoneSubdomains...` errors are the ones that surprise people:
`zone-subdomains` needs both an internal server and declared network zones.
Without network zones the DNS plugin fails to start with
`ErrZoneSubdomainsNoNetworkZones`. Without an internal server the plugin skips
the expansion and reports no error: only a direct call of
`InitNetworkZoneSubdomains` returns `ErrZoneSubdomainsNoInternalServer`.

## 5. Invariants

1. **The platform is authoritative for its zones; the Corefile is derived.**
   `NewCorefile` and `NewCorefileWithForwarders` generate configuration from
   platform state. Hand-editing a generated Corefile is overwritten.
2. **A zone must be signed before DNSSEC status reports it as signed.**
   `SignZone` and `GetDNSSECStatus` are separate operations for that reason.
3. **Record types are a closed set.** Anything outside the thirteen constructors
   is `ErrRecordTypeNotSupported`.
4. **A DNS64 prefix the daemon accepts is one a translator can reverse.**
   `DNS64Config.Validate` runs from `dns.Run` before anything is registered.
   It is stricter than the CoreDNS plugin's own parser on purpose: the plugin
   accepts every multiple of eight from /32 to /96, which admits /72, /80 and
   /88 — lengths RFC 6052 §2.2 never defined and no translator can undo. An
   address synthesised into one of those resolves to nothing and reads as a
   network fault, so it is refused at load instead.
5. **A listener selected for synthesis is a listener that exists.**
   `servers: [public]` with no public server configured is
   `ErrDNS64ServerNotConfigured`, not a section that quietly synthesises
   nowhere.
6. **Persistence goes through DAO/entity, not raw KV** (`dao/`, `entities/`),
   per the portfolio data-access convention.
7. **Zone registration and creation are not idempotent.** A second `Register`
   of a taken name is `ErrZoneAlreadyExists`, not a no-op update. Create zone
   refuses a stored name the same way, whichever tenant holds it:
   `Service.CreateZoneFrom` looks the name up in every row of the zone
   table, in any letter case (RFC 4343), since a configured zone keeps an
   explicit ID, and saves under a claim on the name, a guarded create
   (`quicbaas.GuardedCreator`) in the shared store, so of parallel creates of
   a name, in one daemon or several, one succeeds. The create that took the
   claim releases it when it ends, saved or not, and from then on the stored
   zone refuses the name, which relies on the store's linearizable reads.
   Delete touches no claim, so it cannot free the name under a create in
   progress. A daemon killed during a create, or a release that fails (it is
   logged), leaves the name refused, after a delete too, until the claim
   (`zoneClaimKey`) is removed from the store. `Service.CreateZone`, the gRPC
   `CreateZone` (`pkg/api/daemon/dns_grpc_service.go`) and every transport
   that calls it answer `ErrZoneAlreadyExists` and leave the stored zone as it
   was. The service's tenant and the zone's are checked before the name is
   looked up, so a caller that may not create the zone learns nothing of the
   name. A store that cannot be read, a missing shard included, is an error,
   not a free name. `Save`, `UpdateZone` and the record calls still overwrite.
8. **A record answers the name it owns, and no other.** `ownerMatchesQuery`
   (`owner.go`) compares the WHOLE query name against the record's owner,
   resolved from the relative or fully qualified stored form, case- and
   trailing-dot insensitively (RFC 4343 §3). There is no wildcard synthesis:
   a `*` owner matches the literal name `*.<zone>`. The SOA answers at the
   zone apex only; an RRSIG answers at, and transfers under, the owner it
   signs (`RRSIGRecord.Name`, set by `rrsigToEntity`). First-label matching would
   make a zone holding `www` answer `www.anything.example.com`.
9. **A query with no matching record gets the right KIND of negative answer.**
   `buildResponse` (`plugin.go`) sends NXDOMAIN when `zoneHasName` reports the
   name exists nowhere in the zone and NODATA when it exists without records of
   the queried type, including for empty non-terminals (RFC 1034 §4.3.2,
   RFC 2308 §2). Both carry the zone SOA in the authority section at the
   negative-caching TTL: the lesser of the SOA TTL and its MINIMUM.
10. **Owner-name resolution has one implementation.** `recordOwnerFQDN` serves
   the resolver, the AXFR responder (`transferHeader`) and the DNSSEC signer
   (`resolveName`, `collectOwnerNames`). A second copy
   of this rule must not appear.
11. **The SOA's effective TTL has one definition.** `soaTTL` (the record's own
   TTL, else the zone default) serves the resolver, the negative answer, the
   AXFR responder and the DNSSEC signer. Signing at a different TTL than the
   one served leaves the RRSIG's original TTL disagreeing with its RRset.
12. **An alias is chased, never denied.** `cnameChain` (`plugin.go`) answers a
    non-CNAME query at a CNAME owner with the alias and the target's records
    (RFC 1034 §4.3.2 step 3a), bounded at `maxCNAMEDepth` hops with a visited
    set. A negative answer there would have resolvers cache "no address" for a
    name that has one.
13. **A delegated subtree is referred, never denied.** `delegationFor`
   (`plugin.go`) finds the closest non-apex NS owner enclosing the query;
   `buildResponse` then answers a referral with the AA bit clear rather than
   NXDOMAIN, which would let resolvers cache a false non-existence for a zone
   this server does not hold (RFC 1034 §4.3.2 step 3b). The check precedes the
   answer: data the parent holds at or below a cut is glue, not an answer. A `DS` query AT the cut
   and `NSEC` AT the cut are the exception and stay authoritative
   (`parentSideTypesAtCut`; RFC 4035 §3.1.4.1) — they are parent-side data, and
   referring them would leave every insecure delegation unvalidatable and put
   an RRset the zone stores out of reach. `cnameChain` applies the same cut
   check to every target it follows. Referrals carry
   in-bailiwick glue from the parent's own A/AAAA records (`glueFor`). An NS
   RRset is a cut only when its owner is below the apex AND holds no other data
   in the zone (RFC 2181 §6.1) — the second condition is what keeps a zone
   whose hostname also holds an NS record answering its own hostname.
14. **The DNSSEC type bitmap says SOA at the apex only.** `getTypeBitMapForName`
   reads the apex, never `SOARecord.Name` — shipped templates set that field to
   a non-apex name, and a bitmap bit for an RRset the resolver never serves
   points a validator at a hole. `collectRRsets` likewise skips a zone with no
   SOA rather than signing a nil one.
15. **Two owner-name SETS, and they are not interchangeable.**
   `zoneOwnerNames` is every owner in the zone and answers "does this name
   exist" for negative answers — a DS-only or NSEC3-only owner is a name the
   zone defines. `zoneDataOwnerNames` excludes DNSSEC meta-records and is what
   the signer chains NSEC/NSEC3 over; feeding it the full set would chain the
   signer over its own output, growing the chain on every re-signing.

## 6a. DNS64

`pkg/dns/dns64.go`. Synthesis itself is the upstream CoreDNS `dns64` plugin
(`github.com/coredns/coredns/plugin/dns64`, linked for its side-effect
registration). This package owns the configuration contract, the plugin's
position in the chain, and RFC 7050 discovery.

**Plugin order.** `dnsserver.Directives` is `dns64, trustedPlatform, log,
chaos, forward`. `dns64` is ahead of `trustedPlatform`, not behind it: the
plugin works by letting the rest of the chain answer an AAAA question and
synthesising only when that answer carried no AAAA, so it has to wrap the
authoritative plugin. Behind it, it would have nothing to intercept for the
platform's own zones. Anything that is not an AAAA question in class IN
arriving over IPv6 passes straight through, so the ordering costs nothing
when synthesis is off — and when the section is absent the plugin is never
instantiated at all.

**Scope is per listener, not per zone.** `servers` selects `internal`,
`public`, or both, defaulting to internal. A CoreDNS server block is a zone
list and both of this daemon's blocks are `.`, so a per-zone stanza is not
expressible without splitting blocks — but the decision is not per-zone
anyway. DNS64 is a property of the resolver a client population is pointed
at: the same name must synthesise for an IPv6-only client and stay untouched
for a dual-stack one, and the listener is what separates them. Synthesising
on the public authoritative server would hand the Well-Known Prefix to
resolvers with no route to this translator, which is why it is off there by
default.

**RFC 7050 discovery is ours, not the plugin's.** The upstream plugin has no
`ipv4only.arpa` handling. `serveRFC7050` in `pkg/dns/dns64.go`, called from
`TrustedPlatformPlugin.ServeDNS` before the zone lookup, answers A with
192.0.0.170 and 192.0.0.171 and answers every other type — AAAA included —
with an authoritative NODATA. That absence is the mechanism: the client asks
for AAAA, `dns64` finds no AAAA, looks up A, and synthesises an address the
client reads the prefix out of. Both halves have to be local for the chain to
close, which is the other reason `dns64` is ordered ahead of
`trustedPlatform`.

**DNSSEC.** A synthesised AAAA cannot validate — there is no signature over a
record the resolver invented. RFC 6147 §5.5 describes a DNS64 that declines to
synthesise when the client sets DO and CD; **the upstream plugin implements
neither check**. It synthesises regardless of the DO bit. It does leave AD
clear (`Synthesize` builds its reply with `SetReply`), so it never claims
authentication it does not have, but a validating stub resolver behind it will
fail to validate the synthesised answer. Do not point a validating resolver at
a synthesising listener. This is upstream behaviour, recorded here rather than
worked around locally.

**Prefix agreement.** The prefix must match the NAT64 translator's. On a node
running both, that is the gateway's `nat64.prefix`; nothing enforces the
agreement across the two daemons yet, and a mismatch synthesises addresses
that route to no translator.

## 6. Persistence

`Datastore` wraps the stack's storage through `NewDatastore(storage
quicbaas.Storage, ...)`. Zones and records are entities with DAOs; DNSSEC keys
live in whichever key store backend is configured — which is exactly why §3.1
matters.

## 7. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/dns/*_test.go` | Record construction, parser, config validation, Corefile generation |
| Integration | `test/integration/dns/` (`make integration-test-dns`) | Zones, records, resolution and TLSA records on every transport, against a running service |

`pkg/dns/mocks/` and `NewMockKeyStore()` are the fixtures. `TEST_EXCLUDE`
drops `pkg/dns` from package discovery, but `TEST_UNIT_PKGS` in the `Makefile`
adds it back, so `make test` runs its unit tests.

**Known repo-wide gap:** no `CommandDefinition` type exists in this repository,
so the CLI parity requirement in
`conventions/feature-docs.md` §4 is unmet repo-wide. The DNS CLI is
`platformctl dns` ([cli.md](cli.md)).

## 8. Observability

`OpDNSGetMetrics` (`0x2C`) exposes DNS metrics over QUIC; there is no REST or
gRPC equivalent, so an operator on REST cannot reach it. There is no cache
flush on any transport ([api.md](api.md) §2).

---

## Record types

The record types a platform zone stores and serves.

### Record Types

#### Standard Records

| Type | Purpose | Description |
|------|---------|-------------|
| **A** | IPv4 Address | Maps hostname to IPv4 address |
| **AAAA** | IPv6 Address | Maps hostname to IPv6 address |
| **CAA** | CA Authorization | Controls which CAs can issue certificates |
| **CNAME** | Canonical Name | Alias pointing to another hostname |
| **MX** | Mail Exchange | Mail server for domain with priority |
| **NS** | Name Server | Authoritative nameserver for zone |
| **SOA** | Start of Authority | Zone metadata and authority info |
| **SRV** | Service | Service location with port and priority |
| **TLSA** | TLS Authentication | Associates TLS certificate with domain (DANE) |
| **TXT** | Text | Arbitrary text data (SPF, DKIM, verification) |

#### DNSSEC Records

| Type | Purpose | Description |
|------|---------|-------------|
| **DNSKEY** | DNS Key | Public key for zone signing |
| **DS** | Delegation Signer | Hash of child zone DNSKEY |
| **RRSIG** | Resource Record Signature | Cryptographic signature over RRset |
| **NSEC** | Next Secure | Authenticated denial of existence, generated at signing |
| **NSEC3** | Next Secure v3 | Hashed denial of existence, generated at signing when `nsec-mode: nsec3` |
| **NSEC3PARAM** | NSEC3 parameters | Published with NSEC3 chains |

When DNSSEC is enabled, `DNSSECService.SignZone` clears all six types and
generates them again each time it signs a zone. Values that you configure for
them, including a DS record for a child zone, do not survive signing.

### Record Structure

#### RecordSet

The `RecordSet` contains all records for a zone:

```go
type RecordSet struct {
    ARecords          []*ARecord
    AAAARecords       []*AAAARecord
    CAARecords        []*CAARecord
    CNAMERecords      []*CNAMERecord
    DNSKEYRecords     []*DNSKEYRecord
    DSRecords         []*DSRecord
    MXRecords         []*MXRecord
    NSECRecords       []*NSECRecord
    NSEC3Records      []*NSEC3Record
    NSEC3PARAMRecords []*NSEC3PARAMRecord
    NSRecords         []*NSRecord
    RRSIGRecords      []*RRSIGRecord
    SOARecord         SOARecord
    SRVRecords        []*SRVRecord
    TLSARecords       []*TLSARecord
    TXTRecords        []*TXTRecord
}
```

`pkg/dns/entities/records.go` defines it. The YAML keys below are the `yaml`
tags. The config loader decodes through the `mapstructure` tags, which differ
for five fields: `min_ttl`, `key_tag`, `original_ttl`, `type_covered` and
`matching_type`. In the `dns:` section of the platform config only the
underscore spelling is read; the hyphenated spelling is ignored.

Set a `ttl` on every record in the configuration. Only the SOA falls back to the
zone's `ttl` in query answers; any other record without one is answered with a
TTL of 0. A record added through the CLI, REST or gRPC with no TTL gets
`default-ttl`.

### Owner names

Every record's `name` field is its OWNER — the name the record answers for, and
the only name it answers for. Three forms are accepted and mean the same thing
once resolved against the zone:

| Form | Example in zone `example.com.` | Owner |
|---|---|---|
| Relative | `www` | `www.example.com.` |
| Apex marker | `@` (or omitted) | `example.com.` |
| Fully qualified | `www.example.com.` | `www.example.com.` |

Matching is case-insensitive and exact: a record named `www` answers
`www.example.com.` and NOT `www.anything.example.com.`. Wildcards are not
supported — a `*` owner is matched literally. A record intended for the zone
apex must use `@` or the zone's own name; an apex NS record stored under some
other fully qualified name is not an apex NS record and does not answer one.

The SOA is the exception: it is owned by the zone apex whatever its `name`
field says. See [resolution.md](resolution.md#name-matching).

#### A Record

Maps a hostname to an IPv4 address.

```yaml
a:
  - name: "www"
    value: "192.0.2.100"
    ttl: 3600
  - name: "@"           # Zone apex
    value: "192.0.2.1"
    ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Owner name: relative (`www`), `@` for the apex, or fully qualified |
| `value` | string | IPv4 address |
| `ttl` | uint32 | Time-to-live in seconds (optional) |

#### AAAA Record

Maps a hostname to an IPv6 address.

```yaml
aaaa:
  - name: "www"
    value: "2001:db8::1"
    ttl: 3600
  - name: "mail"
    value: "2001:db8::25"
    ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Hostname |
| `value` | string | IPv6 address |
| `ttl` | uint32 | Time-to-live in seconds (optional) |

#### CNAME Record

Creates an alias that points to another hostname.

```yaml
cname:
  - name: "www"
    value: "example.com."
    ttl: 3600
  - name: "ftp"
    value: "files.example.com."
    ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Alias hostname |
| `value` | string | Target FQDN (must end with dot) |
| `ttl` | uint32 | Time-to-live in seconds (optional) |

#### MX Record

Specifies mail exchange servers for the domain.

```yaml
mx:
  - name: "example.com."
    value: "mail1.example.com."
    priority: 10
    ttl: 3600
  - name: "example.com."
    value: "mail2.example.com."
    priority: 20
    ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Domain receiving mail |
| `value` | string | Mail server FQDN |
| `priority` | uint16 | Lower priority = preferred |
| `ttl` | uint32 | Time-to-live in seconds (optional) |

#### NS Record

Names an authoritative name server for its owner name.

```yaml
ns:
  - name: "example.com."
    value: "ns1.example.com."
    ttl: 3600
  - name: "example.com."
    value: "ns2.example.com."
    ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Zone name |
| `value` | string | Nameserver FQDN |
| `ttl` | uint32 | Time-to-live in seconds (optional) |

#### SOA Record

Start of Authority - required for every zone.

```yaml
soa:
  name: "example.com."
  mname: "ns1.example.com."
  rname: "hostmaster.example.com."
  serial: 2024010101
  refresh: 86400
  retry: 7200
  expire: 604800
  min_ttl: 3600
  ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Zone name |
| `mname` | string | Primary nameserver FQDN |
| `rname` | string | Admin email (`@` replaced with `.`) |
| `serial` | uint32 | Zone serial; see [Serial management](#soa-record-1) |
| `refresh` | uint32 | Seconds before refresh check |
| `retry` | uint32 | Seconds before retry on failure |
| `expire` | uint32 | Seconds before zone expiration |
| `min_ttl` | uint32 | Minimum TTL for negative caching |
| `ttl` | uint32 | SOA record TTL (optional) |

#### SRV Record

Service location for protocols like SIP, XMPP, LDAP.

```yaml
srv:
  - name: "_sip._tcp.example.com."
    target: "sipserver.example.com."
    port: 5060
    priority: 10
    weight: 20
    ttl: 3600
  - name: "_ldap._tcp.example.com."
    target: "ldap.example.com."
    port: 389
    priority: 0
    weight: 100
    ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Service name (`_service._proto.domain.`) |
| `target` | string | Server FQDN |
| `port` | uint16 | Service port number |
| `priority` | uint16 | Lower = preferred |
| `weight` | uint16 | Load balancing within same priority |
| `ttl` | uint32 | Time-to-live in seconds (optional) |

#### TXT Record

Stores arbitrary text data for SPF, DKIM, domain verification. The value is sent
as one character-string, so it can hold at most 255 bytes (RFC 1035 §3.3).

```yaml
txt:
  - name: "example.com."
    value: "v=spf1 mx -all"
    ttl: 3600
  - name: "_dmarc.example.com."
    value: "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"
    ttl: 3600
  - name: "mail._domainkey.example.com."
    value: "v=DKIM1; k=rsa; p=MIIBIjAN..."
    ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Record name |
| `value` | string | Text content |
| `ttl` | uint32 | Time-to-live in seconds (optional) |

#### DNSKEY Record

Public key used for DNSSEC zone signing.

```yaml
key:
  - name: "example.com."
    flags: 257        # 256=ZSK, 257=KSK
    protocol: 3       # Always 3
    algorithm: 13     # ECDSAP256SHA256
    key: "base64-encoded-public-key..."
    ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Zone name |
| `flags` | uint16 | Key flags (256=ZSK, 257=KSK) |
| `protocol` | uint8 | Protocol (always 3) |
| `algorithm` | uint8 | DNSSEC algorithm number |
| `key` | string | Base64-encoded public key |
| `id` | uint64 | Key identifier |
| `ttl` | uint32 | Time-to-live in seconds (optional) |

**Algorithm values the signer supports** ([Supported Algorithms](#supported-algorithms)):

| Value | Algorithm |
|-------|-----------|
| 8 | RSA/SHA-256 |
| 10 | RSA/SHA-512 |
| 13 | ECDSA P-256/SHA-256 |
| 14 | ECDSA P-384/SHA-384 |
| 15 | Ed25519 |

#### DS Record

Delegation Signer - links parent zone to child zone DNSKEY.

```yaml
ds:
  - name: "child.example.com."
    key_tag: 12345
    algorithm: 13
    digest_type: 2
    digest: "hexadecimal-digest-value..."
    ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Delegated zone name |
| `key_tag` | uint16 | Key tag of referenced DNSKEY |
| `algorithm` | uint8 | DNSKEY algorithm |
| `digest_type` | uint8 | Digest algorithm (2=SHA-256, 4=SHA-384) |
| `digest` | string | Hex-encoded digest of DNSKEY |
| `id` | uint64 | Record identifier |
| `ttl` | uint32 | Time-to-live in seconds (optional) |

#### RRSIG Record

Resource Record Signature - cryptographic signature over an RRset.

```yaml
rrsig:
  - name: "www.example.com."
    type_covered: "A"
    algorithm: 13
    labels: 3
    original_ttl: 3600
    expiration: "20250201000000"
    inception: "20250101000000"
    key_tag: 12345
    signer: "example.com."
    signature: "base64-encoded-signature..."
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Owner of the signed RRset; empty means the zone apex (optional) |
| `type_covered` | string | Record type being signed |
| `algorithm` | uint8 | Signing algorithm |
| `labels` | uint8 | Number of labels in owner name |
| `original_ttl` | uint32 | Original TTL of covered RRset |
| `expiration` | string | Signature expiration (YYYYMMDDHHmmSS) |
| `inception` | string | Signature inception (YYYYMMDDHHmmSS) |
| `key_tag` | uint16 | Tag of signing key |
| `signer` | string | Signing zone name |
| `signature` | string | Base64-encoded signature |

#### CAA Record

Certification Authority Authorization - controls which CAs can issue certificates for a domain.

```yaml
caa:
  - name: "example.com."
    flags: 0
    tag: "issue"
    value: "ca.example.net"
    ttl: 3600
  - name: "example.com."
    flags: 0
    tag: "issuewild"
    value: "ca.example.net"
    ttl: 3600
  - name: "example.com."
    flags: 0
    tag: "iodef"
    value: "mailto:security@example.com"
    ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Domain name |
| `ttl` | uint32 | Time-to-live in seconds (optional) |
| `flags` | uint8 | CAA flags (0=not critical, 128=critical) |
| `tag` | string | Property tag (issue, issuewild, iodef) |
| `value` | string | CA domain or reporting URI |

**Tag Values:**

| Tag | Description |
|-----|-------------|
| `issue` | Authorize CA to issue standard certificates |
| `issuewild` | Authorize CA to issue wildcard certificates |
| `iodef` | Report policy violations (mailto: or https: URI) |

**Flags:**

| Value | Meaning |
|-------|---------|
| 0 | Non-critical - CA may ignore if tag is unknown |
| 128 | Critical - CA must refuse if tag is unknown |

#### TLSA Record

Transport Layer Security Authentication - associates TLS certificate with domain for DANE.

Record name format: `_<port>._<protocol>.<hostname>`

```yaml
tlsa:
  - name: "_443._tcp.www.example.com."
    usage: 3
    selector: 1
    matching_type: 1
    data: "sha256-hash-of-certificate..."
    ttl: 3600
  - name: "_25._tcp.mail.example.com."
    usage: 2
    selector: 0
    matching_type: 2
    data: "sha512-hash-of-certificate..."
    ttl: 3600
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Record name (`_port._protocol.hostname`) |
| `ttl` | uint32 | Time-to-live in seconds (optional) |
| `usage` | uint8 | Certificate usage (0-3) |
| `selector` | uint8 | Certificate selector (0-1) |
| `matching_type` | uint8 | Matching type (0-2) |
| `data` | string | Certificate association data |

**Usage Values:**

| Value | Name | Description |
|-------|------|-------------|
| 0 | PKIX-TA | CA constraint with PKIX validation |
| 1 | PKIX-EE | Service certificate constraint with PKIX validation |
| 2 | DANE-TA | Trust anchor assertion (no PKIX validation) |
| 3 | DANE-EE | Domain-issued certificate (no PKIX validation) |

**Selector Values:**

| Value | Description |
|-------|-------------|
| 0 | Full certificate (DER encoding) |
| 1 | SubjectPublicKeyInfo (SPKI) |

**Matching Type Values:**

| Value | Description |
|-------|-------------|
| 0 | Full data (no hash) |
| 1 | SHA-256 hash |
| 2 | SHA-512 hash |

### Record Operations

#### Adding Records

**Programmatically:**

```go
// Add A record to zone
zone.AddARecord(&entities.ARecord{
    Name:  "newhost",
    Value: "192.0.2.50",
    TTL:   3600,
})

// Save zone
err := dnsService.Save(ctx, zone)
```

**Using helper functions:**

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/dns"

// Create records using helper functions
aRecord := dns.NewARecord("www", "192.0.2.100", 3600)
aaaaRecord := dns.NewAAAARecord("www", "2001:db8::1", 3600)
cnameRecord := dns.NewCNAMERecord("alias", "target.example.com.", 3600)
mxRecord := dns.NewMXRecord("example.com.", "mail.example.com.", 10, 3600)
nsRecord := dns.NewNSRecord("example.com.", "ns1.example.com.", 3600)
txtRecord := dns.NewTXTRecord("example.com.", "v=spf1 -all", 3600)
srvRecord := dns.NewSRVRecord("_sip._tcp", "sip.example.com.", 5060, 10, 20, 3600)

// DNSSEC records
dnskeyRecord := dns.NewDNSKEYRecord("example.com.", "publickey...", 257, 3, 13, 3600)
dsRecord := dns.NewDSRecord("child.example.com.", 12345, 13, 2, "digest...", 3600)
rrsigRecord := dns.NewRRSIGRecord("www", "A", 13, 3, 3600, "20250201000000", "20250101000000", 12345, "example.com.", "signature...")

// SOA record
soaRecord := dns.NewSOARecord(
    "example.com.",           // name
    "ns1.example.com.",       // mname
    "hostmaster.example.com.", // rname
    2024010101,               // serial
    86400,                    // refresh
    7200,                     // retry
    604800,                   // expire
    3600,                     // minimumTTL
    3600,                     // ttl
)
```

#### Updating Records

Records are updated by modifying the zone and saving:

```go
// Get zone
zone, err := dnsService.Zone(ctx, "example.com")

// Find and update A record
for _, record := range zone.RecordSet.ARecords {
    if record.Name == "www" {
        record.Value = "192.0.2.200"
        record.TTL = 7200
    }
}

// Increment SOA serial
zone.RecordSet.SOARecord.Serial++

// Save changes
err = dnsService.Save(ctx, zone)
```

#### Deleting Records

**Remove by name:**

```go
zone.RemoveARecord("oldhost")
zone.RemoveAAAARecord("oldhost")
zone.RemoveCNAMERecord("oldalias")
zone.RemoveMXRecord("example.com.")
zone.RemoveNSRecord("example.com.")
zone.RemoveTXTRecord("example.com.")
zone.RemoveSRVRecord("_sip._tcp")
zone.RemoveDNSKEYRecord("example.com.")
zone.RemoveDSRecord("child.example.com.")
zone.RemoveRRSIGRecord("example.com.")

// Save changes
err := dnsService.Save(ctx, zone)
```

#### Listing Records

```go
zone, err := dnsService.Zone(ctx, "example.com")

// Access all records
aRecords := zone.RecordSet.ARecords
aaaaRecords := zone.RecordSet.AAAARecords
cnameRecords := zone.RecordSet.CNAMERecords
mxRecords := zone.RecordSet.MXRecords
nsRecords := zone.RecordSet.NSRecords
soaRecord := zone.RecordSet.SOARecord
srvRecords := zone.RecordSet.SRVRecords
txtRecords := zone.RecordSet.TXTRecords
dnskeyRecords := zone.RecordSet.DNSKEYRecords
dsRecords := zone.RecordSet.DSRecords
rrsigRecords := zone.RecordSet.RRSIGRecords
```

### Special Records

#### SOA Record

- **One per zone**: Each zone must have exactly one SOA record
- **Serial management**: The CLI, REST and gRPC do not raise the serial when a
  record changes. A secondary that compares serials then does not transfer the
  change. In Go code, raise `SOARecord.Serial` before `Save`
- **Timing parameters**: Control zone transfer and caching behavior

**Serial number conventions:**

| Format | Example | Description |
|--------|---------|-------------|
| YYYYMMDDnn | 2024010101 | Date-based with revision |
| Increment | 1, 2, 3... | Simple sequential |
| Unix timestamp | 1704067200 | Seconds since epoch |

#### NS Records

- **Minimum two**: Production zones should have at least 2 NS records
- **Addresses**: Add A or AAAA records for name servers inside the zone

```yaml
ns:
  - name: "example.com."
    value: "ns1.example.com."
    ttl: 86400
  - name: "example.com."
    value: "ns2.example.com."
    ttl: 86400

a:
  # Addresses of the name servers
  - name: "ns1"
    value: "192.0.2.10"
    ttl: 86400
  - name: "ns2"
    value: "192.0.2.11"
    ttl: 86400
```

#### DNSKEY Record

- **Key types**: KSK (257) for signing DNSKEY RRset, ZSK (256) for other records
- **Key rotation**: See [DNSSEC key rollover](#dnssec-key-rollover)
- **Algorithm selection**: Use ECDSA (13, 14) or Ed25519 (15) for new zones

#### DS Record

- **Parent zone**: DS records are published in parent zone
- **Chain of trust**: Links child zone DNSKEY to parent zone
- **Digest algorithm**: The signer generates SHA-256 (2) digests

#### RRSIG Record

- **Signature validity**: Set by the `dnssec:` configuration ([Configuration](#configuration))
- **Covered types**: Each RRset (owner name and type) gets its own RRSIG
- **Inception/expiration**: Absolute UTC timestamps

### Managing Records

`platformctl dns record` ([cli.md](cli.md)) adds, updates, lists, reads and
deletes records. The API equivalents are REST `/api/v1/dns/zones/{zone}/records`
(`PUT` updates a record) and gRPC `DNSService`;
[REST reference](api.md#rest-reference) has the request bodies.

These paths accept A, AAAA, CNAME, MX, NS, TXT, SRV, CAA and TLSA records. They
refuse SOA and the DNSSEC types.

---

## Zones

The zone model and zone management.

### Zone Types

#### Internal Zones

An internal zone has `internal: true`. The internal listener answers it; the
public listener does not. It normally uses a TLD that is not in the IANA root
list:

| TLD | Use Case |
|-----|----------|
| `.internal` | Reserved by ICANN for private use |
| `.local` | Used by mDNS (RFC 6762); may conflict with it |
| `.lan` | Common private network TLD |
| `.corp` | Corporate internal networks |

#### Public Zones

A public zone has `internal: false`, and the public listener answers it.
Resolvers on the internet find it only when the parent zone delegates the
domain to your name servers.

#### Listeners and Registration Checks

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
([Configuration](#configuration)).

### Zone Structure

#### Zone Entity Fields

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

#### Zone Ownership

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

#### SOA Record Requirements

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

#### NS Record Configuration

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

### Zone Operations

#### Creating Zones Programmatically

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

#### Loading Default Zones from Config

At startup the service stores the zones under `dns.internal.zone` and
`dns.public.zone` when they are not stored yet. After that the stored zone is
used, and later changes to its records in the configuration are not applied.

#### Zone Registration Flow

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

#### Zone Persistence

Zones are stored in the platform database through go-quicbaas, keyed by the
zone ID.

### Configuration Examples

#### Internal Zone YAML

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

#### Public Zone YAML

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

#### Macro Expansion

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

### Managing Zones

`platformctl dns zone` and `platformctl dns record` ([cli.md](cli.md)) manage
zones and records. REST `/api/v1/dns/zones` and gRPC `DNSService` offer the same
operations; host registration is `POST /api/v1/dns/register`.
[REST reference](api.md#rest-reference) has the request bodies.

### Error Handling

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

---

## DNSSEC signing

DNSSEC zone signing in `pkg/dns`, with keys held in the go-quicbaas KMS.

### Overview

DNSSEC signs the records of a zone so that a validating resolver can detect a
forged or altered answer. `pkg/dns` signs zones and stores the signatures,
the denial records and the DS record in the zone. The private keys are
generated and held by the go-quicbaas KMS (`dns.NewQuicBaaSKMSKeyStore`, wired
in `newDNSService` and `App.StartDNS`).

#### Signatures in answers

The DNS server does not act on the DNSSEC OK (DO) bit. An answer, a referral or
a negative answer never carries RRSIG, NSEC or NSEC3 records on its own
(`buildResponse`, `pkg/dns/plugin.go`). The stored records are returned to a
query for their own type:

```bash
dig RRSIG example.com @127.0.0.1 -p 8053
dig DNSKEY example.com @127.0.0.1 -p 8053
```

They are also included in a [zone transfer](#zone-transfer-axfr). A validating
resolver that queries this server directly therefore cannot validate its
answers. Do not submit a DS record to the parent zone while this server is the
only authority for the zone: a DS at the parent makes validating resolvers
reject unsigned answers.

#### Key Custody

- **Generation and storage** - the KSK and ZSK are generated in the go-quicbaas KMS on the first signing of a zone, then loaded from it
- **Store** - not selectable: `pkg/dns` sends the KMS the key ID, algorithm and usage only, and does not read the `store:` field of a key configuration
- **Tenant scope** - every key ID carries the zone's tenant (see [Tenant-Scoped Key IDs](#tenant-scoped-key-ids))

### Key Types

#### KSK (Key Signing Key)

The Key Signing Key signs the DNSKEY RRset and establishes the chain of trust.

| Property | Value |
|----------|-------|
| **Purpose** | Signs the DNSKEY RRset |
| **Flags** | 257 (SEP bit set) |
| **Lifetime** | `ksk.lifetime` must be a positive duration (`365d`, `720h`), else startup fails with `ErrInvalidKeyLifetime`; nothing acts on it: there is no automatic rollover |
| **Parent zone** | The parent's DS record names this key |

Signing creates a DS (Delegation Signer) record for the KSK in the zone itself.
Nothing sends it to the parent zone.

#### ZSK (Zone Signing Key)

The Zone Signing Key signs all resource records in the zone.

| Property | Value |
|----------|-------|
| **Purpose** | Signs all other RRsets |
| **Flags** | 256 |
| **Lifetime** | `zsk.lifetime` must be a positive duration (`365d`, `720h`), else startup fails with `ErrInvalidKeyLifetime`; nothing acts on it: there is no automatic rollover |
| **Parent zone** | Not referenced |

Neither key can be rolled over today; see [Key Rollover](#dnssec-key-rollover).

### Supported Algorithms

The following algorithms are supported via go-quicbaas key management:

| Algorithm | ID | Status | Notes |
|-----------|-----|--------|-------|
| ECDSAP256SHA256 | 13 | Recommended | Default algorithm, good balance of security and performance |
| ECDSAP384SHA384 | 14 | Supported | Higher security for sensitive zones |
| RSASHA256 | 8 | Supported | Legacy compatibility, larger signatures |
| RSASHA512 | 10 | Supported | Legacy compatibility, larger key sizes |
| ED25519 | 15 | Supported | Modern, compact signatures |
| ED448 | 16 | Not supported | An unrecognised algorithm falls back to ECDSAP256SHA256 |

#### Algorithm Selection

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

### Key Storage

DNSSEC keys are created in the go-quicbaas KMS (see [Key Custody](#key-custody)).
The backend is not selectable from the `dnssec:` configuration.

#### Tenant-Scoped Key IDs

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

#### Key Configuration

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

### Zone Signing Process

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

#### Signing Example

Sign with `platformctl dns dnssec sign <zone>` and read the DS records with
`platformctl dns dnssec status <zone>` ([CLI](cli.md)), or through the REST or
gRPC API:

```bash
# Sign a zone and save it; the response is the signed zone
curl -X POST https://<host>:8443/api/v1/dns/zones/example.com/sign
```

The gRPC equivalent is `DNSService.SignZone`. Signing with DNSSEC disabled
fails with `ErrDNSSECNotEnabled`.

### Denial of Existence

Signing generates a chain of NSEC or NSEC3 records that prove a name does not
exist. `nsec-mode: nsec3` selects NSEC3; any other value uses NSEC. The server
does not add the chain to negative answers (see
[Signatures in answers](#signatures-in-answers)).

#### NSEC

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

#### NSEC3

NSEC3 uses hashed names to make zone enumeration harder:

| Property | Description |
|----------|-------------|
| **Hash Algorithm** | SHA-1 (mandatory per RFC 5155) |
| **Iterations** | Additional hash rounds (recommend 0-1) |
| **Salt** | The `nsec3-salt` value as configured; empty means no salt |
| **Opt-Out** | Not used: the NSEC3 flags are 0, so every name is covered |
| **FIPS** | **Unavailable.** A FIPS-activated node refuses to start — see below |

##### NSEC3 is unavailable under FIPS activation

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

#### NSEC3 vs NSEC

| Aspect | NSEC | NSEC3 |
|--------|------|-------|
| Zone Enumeration | Possible | Harder: names are hashed |
| Response Size | Smaller | Larger |
| CPU Usage | Lower | Higher |
| Complexity | Simple | Complex |
| Recommendation | Internal zones | Public zones |

### DS Record Generation

The DS (Delegation Signer) record links the child zone to the parent.

#### Digest Type

Each signing run generates one DS record for the KSK with digest type 2,
SHA-256 (`GenerateDS`, `pkg/dns/dnssec.go`), and stores it in the zone.

#### Reading DS Records

```bash
# The ds_records field holds the DS record(s) for submission to the parent
curl https://<host>:8443/api/v1/dns/zones/example.com/dnssec
```

The response carries `enabled`, `zone_signed`, `keys` (DNSKEY) and
`ds_records`. The gRPC equivalent is `DNSService.GetDNSSECStatus`.

#### Parent Zone Submission

The platform does not submit the DS record. Read
[Signatures in answers](#signatures-in-answers) first: submit a DS only when
every authority for the zone serves signatures.

1. Read the DS record from `GET /api/v1/dns/zones/{zone}/dnssec`
2. Submit the DS record to registrar or parent zone operator
3. Wait for propagation (check with `dig DS example.com @parent-ns.example`)

### Configuration

#### Complete Configuration Reference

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

#### Minimal Configuration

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

#### Algorithm Precedence

A zone uses one algorithm for both keys. It is taken from the first of: the
zone's own KSK key config, its ZSK key config, the global `ksk.key`, the
global `zsk.key`, then `default-key` (`getAlgorithmForZone`,
`pkg/dns/dnssec.go`). It is used when the keys are generated: a zone that
already has keys keeps their algorithm when the configuration changes. Setting `ksk.key` to P-384, as below, makes **both**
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

### Signing and Status

DNSSEC is switched on for the whole server by `dnssec.enabled`; there is no
per-zone enable or disable.

| Operation | CLI | REST | gRPC |
|-----------|-----|------|------|
| Sign a zone | `platformctl dns dnssec sign <zone>` | `POST /api/v1/dns/zones/{zone}/sign` | `DNSService.SignZone` |
| DNSSEC status, DNSKEY and DS records | `platformctl dns dnssec status <zone>` | `GET /api/v1/dns/zones/{zone}/dnssec` | `DNSService.GetDNSSECStatus` |

See [REST reference](api.md#rest-reference).

### Troubleshooting

#### Common Issues

| Issue | Cause | Solution |
|-------|-------|----------|
| Chain of trust broken | DS record at the parent missing or wrong | Submit the current DS to the parent |
| Signatures expired | Zone not re-signed within `signature-expiry` (default 30d) | Save the zone or `POST .../sign` |
| A validating resolver answers SERVFAIL | A DS exists at the parent and the answers carry no signatures | Remove the DS at the parent (see [Signatures in answers](#signatures-in-answers)) |
| `KSK validation failed` or `ZSK validation failed` `(stale keys from previous install? ...)` | Keys left from an earlier install | Clean the data directory and retry |

#### Verification Commands

```bash
# The zone's DNSKEY records
dig DNSKEY example.com @ns1.example.com

# The stored signatures at the apex
dig RRSIG example.com @ns1.example.com

# The DS record at the parent
dig DS example.com @parent-ns.example
```

### Standards and references

- [RFC 4033 - DNS Security Introduction](https://datatracker.ietf.org/doc/html/rfc4033)
- [RFC 4034 - Resource Records for DNSSEC](https://datatracker.ietf.org/doc/html/rfc4034)
- [RFC 4035 - Protocol Modifications for DNSSEC](https://datatracker.ietf.org/doc/html/rfc4035)
- [RFC 5155 - NSEC3](https://datatracker.ietf.org/doc/html/rfc5155)
- [RFC 9276 - NSEC3 Guidance](https://datatracker.ietf.org/doc/html/rfc9276)

---

## DNSSEC key rollover

DNSSEC key rollover is **not implemented**. This section states what `pkg/dns` does with zone keys today and what a rollover would need.

### What the code does

Each signed zone has exactly one KSK and one ZSK, held in the go-quicbaas KMS
and scoped by tenant and zone ([DNSSEC signing](#dnssec-signing)).

| Step | Code | Behaviour |
|------|------|-----------|
| First sign | `DNSSECService.SignZone` (`pkg/dns/dnssec.go`) | `LoadKeys` fails, so `generateKeysXKMS` creates a KSK and a ZSK |
| Every later sign | same | Loads the two keys and checks each pair, replaces a stored key whose key tag is 0, clears every DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM and DS record, then publishes the two DNSKEYs and re-signs |
| DS record | `GenerateDS` | One DS for the current KSK, added to the zone itself; nothing sends it to a parent |
| Key replacement | `DNSSECService.PrepareKeyRollover` (`pkg/dns/dnssec.go`) | Deletes the KSK or ZSK, then generates a new one: the key store holds one key per tenant, zone and type, so the new key cannot be generated beside the old one. A failed delete is returned and the current key kept; a failed generation after the delete returns `ErrRolloverKeyDeleted`, since the zone then has no key of that type. The new key uses the global algorithm, not the zone's own key configuration. Only tests call it; no API route, CLI verb or scheduler reaches it |

`dnssec.ksk.lifetime` and `dnssec.zsk.lifetime` are validated at startup
(`ErrInvalidKeyLifetime` unless a positive duration) but nothing schedules a
rollover from them.

### Why replacing a key breaks validation

Because the signer rebuilds the DNSKEY set from the one current KSK and ZSK,
an old key cannot stay published next to the new one. A replaced key
therefore takes effect at once:

- **ZSK**: resolvers that cached signatures from the old ZSK fail to validate
  them until the cached records expire.
- **KSK**: the DS at the parent no longer matches, so the zone is bogus for
  validating resolvers until the parent's DS is replaced by hand.

There is no supported procedure for changing a zone's keys today.

### Not implemented

| Piece | Standard |
|-------|----------|
| ZSK pre-publication rollover | RFC 7583 |
| KSK double-DS rollover | RFC 7583 |
| Key timing states and scheduling from `lifetime` | RFC 7583 |
| CDS/CDNSKEY publication for the parent | RFC 7344 |
| DS update at the parent over DNS UPDATE | RFC 2136 (no UPDATE support, see [Dynamic updates](#dynamic-updates)) |
| Rollover CLI or API | none (`platformctl dns dnssec` signs and reports, it does not roll keys) |

---

## Zone transfer (AXFR)

Outbound AXFR with the platform as primary, as served by `pkg/dns/axfr.go`.

The platform DNS server is a **primary nameserver**. It serves full zone
transfers (AXFR, RFC 5936) over DNS TCP to configured, **TSIG-authenticated**
secondaries. Secondary mode, IXFR and NOTIFY are not implemented; see
[Not Implemented](#not-implemented-1).

### Overview

A zone transfer lets a downstream secondary nameserver obtain a complete copy
of an authoritative zone from the platform. The platform is always the primary
in this relationship: secondaries **pull** the zone from the platform; the
platform never pulls a zone from an upstream primary.

| Benefit | Description |
|---------|-------------|
| **Redundancy** | Secondaries keep answering queries if the platform is unreachable |
| **Load Distribution** | Query load is spread across the platform + secondaries |
| **Geographic Distribution** | Place secondaries closer to clients for lower latency |

#### What "primary" means here

- The platform holds the authoritative zone data in its own store (the same
  zone/record store used by the DNS API).
- A secondary sends an `AXFR` query for a zone over **TCP**, signed with a
  configured **TSIG** key.
- The platform validates the TSIG, then sends the full zone in one DNS message — the apex SOA,
  every record in the zone (including any DNSSEC records), and a closing apex
  SOA, in RFC 5936 order — signing the response with the same key.
- Any request that is not TCP, not TSIG-signed, or signed with an
  unconfigured/unauthorized key is **refused** and security-logged. The
  responder is **fail-closed**: with no configured keys, every transfer
  request is refused.

### Where the AXFR responder lives (transport)

AXFR is a **DNS operation over TCP** on the DNS listeners (8053 public, 9053
internal by default), not one of the platform's five
API protocols (REST/gRPC/QUIC/MCP/Unix). The wire responder therefore lives in
the authoritative DNS server itself — the CoreDNS `trustedPlatform` plugin —
which is where secondaries connect. It is **not** exposed through the API
protocols, because a secondary nameserver speaks DNS, not the platform SDK.

The DNS server validates the request TSIG (the configured keys are installed
into the server's TSIG secret table at startup) and signs the AXFR response.
The records on the wire come from `dns.BuildZoneTransfer`.

No API transport serves a transfer or an export preview: there is no
`/api/v1/dns/transfer` route, and the `Service.ZoneTransfer` method has no
caller outside `pkg/dns`.

### Configuration

Zone transfers are configured under `dns.transfer`. Transfers are **off by
default**; they are served only when `enabled: true` and at least one TSIG key
is configured (fail-closed).

```yaml
dns:
  transfer:
    enabled: true
    tsig-keys:
      - name: "secondary1."          # TSIG key name (canonicalized to lowercase FQDN)
        algorithm: "hmac-sha256"      # read but not enforced; see below
        secret: "<base64 secret>"     # base64-encoded shared HMAC secret
```

#### `dns.transfer` options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | `false` | Master switch for the outbound AXFR responder |
| `tsig-keys` | list | `[]` | Shared TSIG keys authorized to pull zone transfers |

#### `tsig-keys[]` options

| Option | Type | Required | Description |
|--------|------|----------|-------------|
| `name` | string | Yes | TSIG key name; canonicalized to a lowercase FQDN (e.g. `secondary1.`) |
| `algorithm` | string | No | Loaded but not used: the response is signed with the algorithm of the request's TSIG (hmac-sha256 when the request names none) |
| `secret` | string | Yes | Base64-encoded shared HMAC secret. Keep it out of checked-in config |

A key with an empty `name` or `secret` is ignored. If no valid key remains,
the responder stays fail-closed.

### Secondary (BIND) configuration example

A downstream BIND secondary pulling from the platform (primary at
`192.0.2.1`, public listener on its default port 8053):

```
key "secondary1." {
    algorithm hmac-sha256;
    secret "<same base64 secret as dns.transfer.tsig-keys[].secret>";
};

server 192.0.2.1 {
    keys { "secondary1."; };
};

zone "example.com." {
    type secondary;
    primaries { 192.0.2.1 port 8053 key "secondary1."; };
    file "db.example.com.";
};
```

### Security

| Control | Implementation |
|---------|----------------|
| TSIG authentication | Mandatory. Requests without a TSIG, or with an unconfigured key, are refused |
| TSIG verification | The DNS server verifies the request MAC before the handler runs (`TsigStatus`) |
| TCP-only | AXFR over UDP is refused (RFC 5936 §4.2) |
| Fail-closed | No configured keys ⇒ every transfer refused |
| No data leak | Refused transfers reply `REFUSED` with an empty answer section |
| Audit logging | Every refusal is written to the security log with the offender address and reason |
| Response signing | The AXFR response is signed with the requesting key so the secondary can authenticate it |

**Best practices**

- Use a distinct TSIG key per secondary (or per trust domain) to limit blast
  radius and simplify rotation.
- Configure secondaries to sign with `hmac-sha256` or `hmac-sha512`; the
  platform answers with whatever algorithm the request used.
- Keep secrets out of checked-in config.
- Rotate TSIG keys on a regular cadence.

### Not Implemented

The code reads none of this configuration:

| Feature | Status |
|---------|--------|
| **IXFR** (incremental, RFC 1995) | Not implemented — an `IXFR` query is served as a full `AXFR` |
| **Serial update on a record change** | Not implemented — a secondary that compares serials does not see a change made through the CLI or API ([SOA Record](#soa-record-1)) |
| **Multi-message AXFR** (RFC 5936 §2.2) | Not implemented — the whole zone is one DNS message, so a zone that does not fit in 65535 bytes cannot be transferred |
| **NOTIFY** (RFC 1996) | Not implemented — secondaries poll on their SOA refresh timer |
| **Secondary/slave mode** | Not implemented — the platform is primary-only and never pulls a zone |
| **IP-based `allow-transfer` ACLs** | Not implemented — authorization is by TSIG key, not source IP |
| **Per-zone key scoping / rate limiting** | Not implemented — a configured key may transfer every zone the listener serves; the public listener does not serve internal zones |
| **Transfer or export over the API transports** | Not implemented — no REST, gRPC, QUIC, MCP or Unix surface, and no `platformctl` command |

### Standards and references

- [RFC 5936 - DNS Zone Transfer Protocol (AXFR)](https://datatracker.ietf.org/doc/html/rfc5936)
- [RFC 8945 - Secret Key Transaction Authentication for DNS (TSIG)](https://datatracker.ietf.org/doc/html/rfc8945)
- [RFC 1995 - Incremental Zone Transfer in DNS (IXFR)](https://datatracker.ietf.org/doc/html/rfc1995)
- [RFC 1996 - DNS NOTIFY](https://datatracker.ietf.org/doc/html/rfc1996)

---

## DANE and TLSA records

TLSA records the platform publishes for its own certificates (RFC 6698, RFC 7671), and the `dns.dane` keys that drive them.

### Overview

A TLSA record at `_<port>._tcp.<hostname>.` binds a TLS certificate to a name
(RFC 6698 §2). A client trusts it only if the zone is DNSSEC-signed and it
validates the chain, so DANE needs [DNSSEC](#dnssec-signing) on the zone.

```
_443._tcp.www.example.com. IN TLSA <usage> <selector> <matching-type> <data>
```

| Field | Values (RFC 6698 §2.1) |
|-------|------------------------|
| Usage | 0 PKIX-TA, 1 PKIX-EE, 2 DANE-TA, 3 DANE-EE |
| Selector | 0 full certificate, 1 SubjectPublicKeyInfo |
| Matching type | 0 exact, 1 SHA-256, 2 SHA-512 |

The record's YAML fields are in [TLSA Record](#tlsa-record).

### Configuration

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

### What publishes TLSA records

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
`_<port>._tcp.<hostname>.`. A webservice certificate takes the port from
`default-port` (443 when 0) and the hostname from the certificate CN; a BMC
renewal or replacement takes port 443 and the DNS name the BMC was enrolled
with, and publishes nothing when there is no such name. For webservice certificates the zone is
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

### Rollover

With DANE-TA (usage 2), renewing a leaf under the same CA leaves the record
valid; only a CA change needs a new record. For DANE-EE, a BMC renewal or an
uploaded BMC certificate publishes the new record before the certificate is
deployed (RFC 7671 §8.1), at `rollover-ttl`, or 2 x `ttl` when that is 0. The
webservice and ACME paths publish after issuance and have no pre-publish step.

The earlier DANE-EE record is not removed when the certificate is replaced. It
stays in the zone until it is deleted
(`platformctl dns record`, [cli.md](cli.md)) or the BMC's factory certificate
is restored.

### Checking a record

```bash
# The record
dig TLSA _443._tcp.www.example.com @127.0.0.1 -p 8053

# SHA-256 of the certificate's SPKI (selector 1, matching type 1)
openssl x509 -in cert.pem -pubkey -noout | \
  openssl pkey -pubin -outform DER | openssl sha256
```

The server does not attach signatures to a TLSA answer; see
[Signatures in answers](#signatures-in-answers). The zone's TLSA
records are also listed by
`GET /api/v1/dns/zones/{zone}/records?type=TLSA` ([api.md](api.md)).

### Standards and references

- [RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698) · [RFC 7671](https://datatracker.ietf.org/doc/html/rfc7671)

---

## ACME dns-01 challenges

dns-01 ACME challenges answered from the platform's DNS zones (`pkg/dns/`, `pkg/app/bmc_cert.go`).

### Overview

The DNS subsystem takes part in ACME `dns-01` (RFC 8555 §8.4) in two places:

| Role | Who | Code |
|------|-----|------|
| **Client side**: publish the challenge TXT record | BMC certificate issuance | `pkg/app/bmc_cert.go` |
| **Server side**: verify a client's TXT record | the platform ACME server, when `dns-01` is in its `challenges` list | `buildChallengeMap`, `pkg/daemon/commands/serve.go` |

No other certificate publishes its challenge record through the DNS service.
The platform's own ACME server is described in [docs/ca/acme.md](../ca/acme.md).

### Publishing a challenge (BMC certificates)

A BMC certificate request is built with `ChallengeType: "dns-01"`
(`buildBMCACMERequest`, `pkg/app/bmc_cert.go`). BMCs sit on isolated management VLANs, so
`dns-01` is the only challenge the BMC config accepts; see
[docs/bmc/user.md](../bmc/user.md).

| Step | What happens |
|------|--------------|
| Setup | `dns01.ComputeChallengeValue(keyAuth)` gives the TXT value (base64url SHA-256 of the key authorization, RFC 8555 §8.4). The record `_acme-challenge.<authz-value>` is added through the DNS service's `AddRecord` with type `TXT`. |
| TTL | The request's TTL, or `60` seconds when it is unset or not positive. |
| Authz value | `certificate.acme.authz-value`, falling back to the certificate subject CN. |
| Cleanup | `DeleteRecord(name, "TXT")` after the challenge, best effort: a failure is logged at info level and does not fail issuance. |

`Service.AddRecord` (`pkg/dns/service.go`) files the record in the
longest stored zone whose name is a suffix of the record name (`zoneForName`), so `_acme-challenge.bmc.internal.example.com.`
lands in `internal.example.com.` when that zone exists. It then adds the
record and saves the zone. With `dns.dnssec.enabled`, every zone save re-signs
the zone ([Zone Signing Process](#zone-signing-process)), so the TXT record is
served with an RRSIG.

### Verifying a challenge (platform ACME server)

The ACME server on a webservice is configured under its `acme:` block
(`ACMEConfig`, `pkg/webservice/v1/config.go`):

```yaml
acme:
  enabled: true
  directory: https://server.example.com/api/v1/acme/directory
  challenges:
    - dns-01
```

`buildChallengeMap` maps `http-01`, `dns-01`, `enroll-01`, `endorse-01` and
`device-attest-01` to verifiers. Any other name in the list, or
`device-attest-01` in a build that does not carry its verifier, stops platformd
at startup with `ErrChallengeVerifierUnavailable`. `dns-01` calls the SDK's
`ACMEVerifyDNS01` with the `*net.Resolver` the SDK ACME server passes in.
The ACME server itself is documented in [docs/ca/acme.md](../ca/acme.md).

### Wildcards

RFC 8555 §8.4: a wildcard name validates at the base domain, so `*.example.com`
uses `_acme-challenge.example.com`.

### Debugging

```bash
# The challenge record on the public server (default port 8053)
dig TXT _acme-challenge.example.com @127.0.0.1 -p 8053

# With its signature, when DNSSEC is enabled
dig TXT _acme-challenge.example.com @127.0.0.1 -p 8053 +dnssec
```

The zone's records are also readable over the API:
`GET /api/v1/dns/zones/{zone}/records?type=TXT` ([api.md](api.md)).

### CAA

A zone can carry CAA records (`caa:` in the zone's `records`,
[configuration.md](configuration.md#zones)) to restrict which CAs may issue for
it. CAA is a zone record like any other; nothing in the ACME path reads it.

---

## Dynamic updates

RFC 2136 DNS UPDATE is **not implemented**, as a server or as a client. This section states how records change today and what is missing.

### How records change today

| Path | Code | Notes |
|------|------|-------|
| Record and zone API on every transport | [api.md](api.md#2-capability-matrix) | Add, update and delete records; create, update, delete and sign zones |
| `Register` route | `Service.Register` | Gated by `allow-registration` and the per-zone-kind switches ([configuration.md](configuration.md#top-level-keys)) |
| Platform-internal writers | `pkg/app`, `pkg/bootstrap` | Each webservice's A/AAAA record ([configuration.md](configuration.md#top-level-keys)), TLSA records ([DANE and TLSA records](#dane-and-tlsa-records)), a BMC's address record at enrollment, the BMC certificate's dns-01 TXT record ([ACME dns-01 challenges](#acme-dns-01-challenges)) |

The DNS service re-signs the zone on a record or zone write when DNSSEC is
enabled ([DNSSEC signing](#dnssec-signing)).

### What the DNS wire protocol does

The CoreDNS plugin (`TrustedPlatformPlugin.ServeDNS`, `pkg/dns/plugin.go`)
answers queries and serves AXFR/IXFR to TSIG-authenticated secondaries
([Zone transfer (AXFR)](#zone-transfer-axfr)). Any opcode other than QUERY (an
UPDATE, a NOTIFY) gets NOTIMP (RFC 1035 §4.1.1 RCODE 4): the plugin returns
that rcode and the CoreDNS server writes the reply, so an UPDATE is never
applied and never answered as a query. A query with no question gets FORMERR
(RCODE 1) the same way.

TSIG keys exist only for zone transfer (`dns.transfer.tsig-keys`,
`TSIGKey` in `pkg/dns/config.go`). Nothing signs or verifies an UPDATE
with them.

### Attestation-gated updates

`pkg/dns/attestation` holds a `Guard` (`NewGuard`, `VerifyForUpdate`,
`VerifyForQuery`) that checks a per-zone attestation policy. Only its own
tests call it: no route, plugin or service uses it, and the `dns.attestation`
keys have no effect ([configuration.md](configuration.md#attestation)).

### Not implemented

- RFC 2136 UPDATE processing on the platform's DNS server, including
  prerequisites (an UPDATE is refused with NOTIMP today).
- A DDNS client that sends UPDATE to another server, so DS records are never
  pushed to a parent zone ([DNSSEC key rollover](#dnssec-key-rollover)).
- TSIG (RFC 8945) or SIG(0) authentication of updates.

---

## Encrypted DNS (DoT and DoH)

DNS over TLS and DNS over HTTPS are not implemented.

The platform DNS server does not support DNS over TLS (DoT, RFC 7858) or DNS over
HTTPS (DoH, RFC 8484). There is no listener, configuration key or command for
either one.

### What the Server Provides

| Path | Transport |
|------|-----------|
| Public listener | Plain DNS over UDP and TCP, port 8053 by default (`DefaultPublicPort`) |
| Internal listener | Plain DNS over UDP and TCP, port 9053 by default (`DefaultInternalPort`) |
| Queries to `forwarders` | Plain DNS to the configured addresses |

Queries and answers are not encrypted on any of these paths. Someone who can
observe the network between a client and the server can read them. To protect
them, carry DNS traffic inside an encrypted tunnel that you manage, or put a
separate DoT or DoH proxy in front of the listeners.

---

## Security controls

The controls `pkg/dns` applies today, and the ones it does not have. `platformctl dns` ([cli.md](cli.md)) reaches the same `DNSService` RPCs as the API, under the same authorization.

### Controls in the code

| Control | Code | What it does |
|---------|------|--------------|
| API authorization | [api.md](api.md#4-authorization) | gRPC and MCP calls need a `dns` scope (`read`, `write`, `delete`); REST `/api/v1/dns/**` needs the `admin` role |
| Zone tenant check | `Service.authorizeZoneAccess` | `Save`, `SaveAndSign`, `SignZone`, `Delete` and `Zone` refuse a zone whose `TenantID` differs from the service's own |
| Internal zones off the public listener | `ServeDNS`, `pkg/dns/plugin.go` | A public-port query for a zone marked `internal` is not answered from the zone |
| Zone transfer | [Zone transfer (AXFR)](#zone-transfer-axfr) | Off by default; AXFR/IXFR only to TSIG-authenticated secondaries, others get REFUSED |
| DNSSEC signing | [DNSSEC signing](#dnssec-signing) | Zones are signed with keys held in the go-quicbaas KMS; NSEC or NSEC3 by `dnssec.nsec-mode`. Answers do not carry the signatures ([Signatures in answers](#signatures-in-answers)) |

#### Tenant check

The tenant compared is the DNS service's own (`Params.TenantID`, set from the
platform tenant in `newDNSService`), not the caller's. A zone saved with
no tenant takes the service's (`ensureZoneTenantID`).
An unset service tenant fails with `ErrMissingTenantContext`; a mismatch fails
with `ErrUnauthorizedZoneAccess` and a warning naming both tenants, the zone
and the action. `Register` checks only that the name is free
([api.md](api.md#6-zone-registration-has-no-ownership-check)).

#### Internal and public listeners

| Listener | Default port | Serves |
|----------|--------------|--------|
| Internal | 9053 | Every zone |
| Public | 8053 | Zones not marked `internal` |

`dns.internal` and `dns.public` take only `port`, `forwarders` and `zone`
(`pkg/dns/config.go`); there is no bind-address key, so which
networks reach each port is up to the host firewall.

A public-port query for an internal zone is logged as an error and a
high-severity security event, then passed to the next plugin. No answer from
the zone reveals that it exists.

#### DNSSEC keys

The KSK and ZSK are created in the go-quicbaas KMS
(`NewQuicBaaSKMSKeyStore`). `pkg/dns` asks for no particular store, and the
`store:` field of a key configuration is not read. Key IDs are
`dnssec_<tenant>_<zone with dots as hyphens>_<ksk|zsk>` (`makeKeyID`,
`pkg/dns/dnssec_keystore.go`). Algorithms are listed in
[Supported Algorithms](#supported-algorithms).

### Security events

These go to the daemon logger's security channel (`Logger.Security`):

| Event | Severity | Code |
|-------|----------|------|
| Public-port query for an internal zone | High | `ServeDNS`, `pkg/dns/plugin.go` |
| Refused zone transfer | Medium | `pkg/dns/axfr.go` |

A refused tenant check is a plain warning (`authorizeZoneAccess`), not a
security event. Zone and record changes have no DNS-specific audit log.

### Not implemented

| Control | State |
|---------|-------|
| TPM-held or PCR-sealed DNSSEC keys | `pkg/dns` cannot select a TPM store or bind a key to PCR values |
| Query rate limiting, response rate limiting, connection limits | No plugin is loaded and no `dns:` key configures one ([What runs](user.md#what-runs)) |
| Signed DNS UPDATE (TSIG, SIG(0)) | No UPDATE support ([Dynamic updates](#dynamic-updates)) |
| Attestation-gated updates | `pkg/dns/attestation` is not wired ([configuration.md](configuration.md#attestation)) |
| DNS over TLS or HTTPS | Not served ([Encrypted DNS (DoT and DoH)](#encrypted-dns-dot-and-doh)) |
| Key rollover and scheduled re-signing | [DNSSEC key rollover](#dnssec-key-rollover), [Routine task: re-sign before signatures expire](user.md#routine-task-re-sign-before-signatures-expire) |

The keys `dns.rate-limit`, `dns.ddns` and `dnssec.signatures` do not exist.

---

## 9. Related

- [architecture.md](architecture.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- Deep dives:
  [DNSSEC signing](#dnssec-signing), [DNSSEC key rollover](#dnssec-key-rollover),
  [DANE and TLSA records](#dane-and-tlsa-records), [Encrypted DNS (DoT and DoH)](#encrypted-dns-dot-and-doh),
  [Dynamic updates](#dynamic-updates), [ACME dns-01 challenges](#acme-dns-01-challenges),
  [Operating the DNS service](user.md#operating-the-dns-service), [configuration.md](configuration.md)
