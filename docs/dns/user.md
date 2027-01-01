# DNS — Using It

> **Status: REFERENCE** · Last verified: 2026-12-27
> Task-oriented guide for operators running the platform's authoritative DNS.
> Internals are in [engineering.md](engineering.md).

---

## What this is

The platform runs its own authoritative DNS: zones, records, DNSSEC signing,
DANE/TLSA publication, and a resolver with forwarders. It is authoritative for
platform names, so the CoreDNS configuration is **generated** from platform
state rather than hand-maintained.

---

## The CLI and the API

Every task below is shown as an API call. Each one also has a
`platformctl dns` verb ([cli.md](cli.md)) that sends the same `DNSService`
RPC.

---

## First configuration

### Quick Start

#### Enable DNS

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

#### Query the DNS Server

```bash
# Query internal zone
dig @localhost -p 9053 ns1.example.internal A

# Query public zone
dig @localhost -p 8053 www.example.com A

# Query SOA record
dig @localhost -p 9053 example.internal SOA
```

#### Register a Device

Devices register with `platformctl dns register <fqdn> <ip>` ([cli.md](cli.md))
or through the REST API, with a bearer token that has the permission
([api.md](api.md)):

```bash
curl -X POST https://localhost:8443/api/v1/dns/register \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"fqdn": "newhost.example.com", "ip": "203.0.113.60"}'
```

---

## Decide whether hosts may register

A host can register its own name and address with the `Register` call. Three
keys control it, and all three are off by default:

| Key | Effect |
|---|---|
| `allow-registration` | The master switch. While it is off, every registration is refused. |
| `allow-internal-registration` | Allows names outside the server's own zones that end in a private top-level domain. |
| `allow-external-registration` | Allows names outside the server's own zones that end in a public top-level domain. |

Leave each one off unless you need it. [configuration.md](configuration.md)
lists every key.

A name inside one of the server's own zones needs only the master switch, but
its address must fit the zone. The internal zone accepts only RFC 1918 IPv4
addresses, and the public zone refuses them.

DNSSEC signing keys are held in the platform's own key store. There is no
setting to choose another one.

---

## Zones and records

```bash
DNS=https://platform.example.com:8443/api/v1/dns

# List zones
curl -s -H "Authorization: Bearer $TOKEN" $DNS/zones

# Create a zone
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" $DNS/zones \
     -d '{"name":"apps.example.com.","ttl":3600}'

# Add a record
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" $DNS/zones/apps.example.com./records \
     -d '{"record":{"type":"RECORD_TYPE_A","a":{"name":"web","value":"203.0.113.10","ttl":300}}}'

# List records
curl -s -H "Authorization: Bearer $TOKEN" $DNS/zones/apps.example.com./records

# Delete a record: keyed by type AND name
curl -s -X DELETE -H "Authorization: Bearer $TOKEN" \
     $DNS/zones/apps.example.com./records/A/web
```

Deleting a record takes both the type and the name in the path, so `A web` and
`AAAA web` are removed independently.

Write zone names with the trailing dot.

You can write nine record types: A, AAAA, CNAME, MX, NS, SRV, TXT, CAA and
TLSA. The SOA is written when the zone is created, and the DNSSEC records when
it is signed.

Creating a zone under a name that exists is refused, and the stored zone is
unchanged. Use update to change a zone's TTL or description.

---

## Signing a zone

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" $DNS/zones/apps.example.com./sign
curl -s -H "Authorization: Bearer $TOKEN" $DNS/zones/apps.example.com./dnssec
```

Signing and status are separate operations: a zone is not "signed" because
signing was requested, only because status says so.

Signing and status are available on REST, gRPC, the Unix socket and MCP
(`dns_zone_sign`, `dns_zone_dnssec_status`). QUIC does not carry them.

---

## Operational reads are QUIC-only

Two things an operator regularly wants have **no REST and no gRPC route**:

| Task | QUIC opcode |
|---|---|
| Read DNS metrics | `OpDNSGetMetrics` (`0x2C`) |
| Read DNS config | `OpDNSGetConfig` (`0x2A`) |

There is no way to change DNS config at runtime or to flush a cache on any
transport: change the configuration and restart.

---

## If you are driving DNS from an AI/MCP client

There are two tool families for the same operations: `dns_create_zone` and
`dns_zone_create` both create a zone. Every tool in both requires a scope:
`dns:read`, `dns:write` or `dns:delete`.

The `dns_zone_*` and `dns_record_*` family, with `dns_lookup` and
`dns_register`, takes the same messages as gRPC and is the only one that can
update, sign and register. The other family takes a record's full name instead
of a zone and a relative name. [MCP reference](api.md#mcp-reference)
lists every tool with its scope and arguments.

---

## Serving IPv6-only clients (DNS64)

An IPv6-only client cannot reach a name that has only an A record. DNS64
answers it with an AAAA built from a NAT64 translator's prefix, and the
translator turns the flow back into IPv4. **You need both halves.** This is the
DNS half; the translator is the gateway's `nat64:` service, and turning this on
without one produces answers that route nowhere.

Add a `dns64:` section to the DNS configuration:

```yaml
dns:
  dns64:
    enabled: true
    prefix: "64:ff9b::/96"   # must match the translator's prefix
    servers: [internal]      # default; add "public" only if you mean it
```

Everything is optional but `enabled`. The prefix defaults to the RFC 6052
Well-Known Prefix, `64:ff9b::/96`, and the section applies to the internal
listener only.

**What the settings do**

| Key | Effect |
|---|---|
| `prefix` | The translator's prefix. Must be /32, /40, /48, /56, /64 or /96, and the Well-Known Prefix only at /96. Anything else is refused at startup. |
| `servers` | Which listeners synthesise: `internal`, `public`, or both. |
| `translate-all` | Synthesise even for names that already have AAAA. Only for a network with no route to native IPv6 at all. |
| `allow-ipv4` | Synthesise for queries arriving over IPv4. Off by default, because a client that asked over IPv4 can usually reach the IPv4 address itself. |

**Three things to know before you turn it on**

1. **Do not point a validating resolver at a synthesising listener.** A
   synthesised AAAA has no signature — the resolver invented it. The upstream
   plugin synthesises regardless of whether the client asked for DNSSEC, so a
   validating stub behind it will fail to validate the answer. It never claims
   authentication it does not have (the AD bit stays clear), but validation
   will fail.
2. **Leave `servers` at the default unless you have a reason.** Synthesising on
   the public authoritative server hands the Well-Known Prefix to resolvers on
   the internet that have no route to your translator.
3. **The prefix has to match the translator's, and nothing checks that for
   you.** The two daemons are configured separately. A mismatch synthesises
   addresses that reach no translator, which looks like a routing fault rather
   than a DNS one.

**Checking it works.** Query the discovery name from an IPv6 client:

```
dig @<internal-server> AAAA ipv4only.arpa
```

The answer should be two AAAA records inside your prefix. `ipv4only.arpa` has A
records and deliberately no AAAA, so it is the one name whose answer is always
synthesised — RFC 7050 uses exactly that to let a client discover the prefix.
An empty answer means synthesis is not on for that listener.

---

## Troubleshooting

**The DNS service will not start, and the error mentions resolver servers.**
The configuration has a `dns.resolver` section with no `servers`
(`ErrNoResolverServers`). Add a server or remove the section. A malformed entry
gives `ErrInvalidResolverAddress` or `ErrInvalidResolverPort`.

**The service will not start, and the error mentions zone subdomains.**
Subdomain expansion needs **both** an internal server and declared network
zones. Configuring one without the other is refused at load rather than
producing zones that resolve to nothing.

**The service will not start, and the error mentions a configured zone.**
A stored zone that cannot be decoded stops the start. The error names the
configured zone and the ID of the stored one. The stored zone is left as it is
and is not replaced by the configured one.

**A record will not save and the type is rejected.**
It is not one of the nine types you can write.

**Registering a host returns "already exists".**
A zone of that name is already on the server. Add the host's record to that
zone instead.

**Everything returns 503 (gRPC `UNAVAILABLE`, reason `SERVICE_NOT_CONFIGURED`).**
The daemon configuration has no `dns:` section, so no DNS service started.
Configuration, not a crash.

**Hand edits to the CoreDNS Corefile keep disappearing.**
The Corefile is generated from platform state. Change the platform's zones and
forwarder configuration instead.

---

## Operating the DNS service

What an operator can observe and maintain in the platform's DNS server (`pkg/dns`) today. Every task below goes through `platformctl dns` ([cli.md](cli.md)), the [DNS API](api.md) or `dig`.

### What runs

Each listener is one CoreDNS server block built by `corefileBlock`
(`pkg/dns/corefile.go`). It loads only these plugins:

| Plugin | Effect |
|--------|--------|
| `trustedPlatform` | Answers from the platform's zones and serves AXFR/IXFR ([resolution.md](resolution.md), [Zone transfer (AXFR)](engineering.md#zone-transfer-axfr)) |
| `log` | One stdout line per query |
| `chaos` | Answers CHAOS-class `version.bind`-style queries |
| `dns64` | Only when `dns64` is configured ([configuration.md](configuration.md#dns64)) |
| `forward` | Only when forwarders are set |

The public listener defaults to port 8053 and the internal one to 9053
(`DefaultPublicPort`, `DefaultInternalPort`, `pkg/dns/config.go`).

### Monitoring

There is no DNS health endpoint and no Prometheus metric: neither the
`health` nor the `prometheus` CoreDNS plugin is loaded, and no `dns:` key
configures one.

| Check | How |
|-------|-----|
| Listener answers | `dig @<host> -p 8053 <zone> SOA` (internal zones: `-p 9053`) |
| Zone is signed | `dig @<host> -p 8053 <zone> DNSKEY`, or the DNSSEC status call ([api.md](api.md#2-capability-matrix)) |
| Zone and record counts | QUIC `OpDNSGetMetrics` (`handleDNSGetMetrics`, `pkg/api/daemon/quic_dns.go`) |

`OpDNSGetMetrics` sets only `zone_count` and `total_records`. Its other
fields (`queries_total`, `cache_hits`, `cache_misses`, `dnssec_validated`,
`forwarded_queries`) are always zero.

### Logging

DNS logs go to the daemon's logger (`Configuration.Logger`); there is no
DNS-specific logging key.

- `ServeDNS` (`pkg/dns/plugin.go`) logs every query and every answer at
  info level, the answer with its records, on top of the `log` plugin's line.
- A public-listener query for an internal zone is logged as a high-severity
  security event and passed to the next plugin instead of answered from the
  zone.

### Routine task: re-sign before signatures expire

RRSIGs are valid for `dnssec.signature-expiry` (default 30 days). A zone is
signed when it is saved and, when the key store is set at startup, only if it
has no signatures (`SignUnsignedZones` and `needsDNSSECSigning`,
`pkg/dns/plugin.go`). Nothing re-signs on a schedule, so the stored signatures of
a zone untouched for that long expire. Re-sign each
signed zone well inside the window with the sign call
([api.md](api.md#2-capability-matrix), [DNSSEC signing](engineering.md#dnssec-signing)).

### Backup and recovery

Zones are stored through go-quicbaas (`dns.quicbaas`,
[configuration.md](configuration.md#top-level-keys)), and DNSSEC private keys in the
go-quicbaas KMS ([DNSSEC signing](engineering.md#dnssec-signing)). They are backed up with that
storage; the DNS service has no export, import or backup verb.

Two ways to copy a zone's contents:

- Read it through the API (get zone, list records) and re-create it with
  create zone and add record.
- Pull it over AXFR to a TSIG-authenticated secondary
  ([Zone transfer (AXFR)](engineering.md#zone-transfer-axfr)).

A zone restored without its keys is signed with new keys, so a DS at the parent
no longer matches ([DNSSEC key rollover](engineering.md#dnssec-key-rollover)).

### Not available

Maintenance mode, a DNS cache to size or flush, performance keys
(`dns.performance`, `dns.cache`), scheduled backups, and DNS cluster
commands do not exist.

---

## Symptoms and log messages

Symptoms of the platform's DNS server (`pkg/dns`) and what causes them in the code. Checks use `dig`, `platformctl dns` ([cli.md](cli.md)) and the [DNS API](api.md).

### Quick checks

The public listener defaults to port 8053 and the internal one to 9053
([What runs](#what-runs)).

```bash
dig @127.0.0.1 -p 8053 example.com. SOA            # public zone
dig @127.0.0.1 -p 9053 example.internal. SOA       # internal zone
dig @127.0.0.1 -p 8053 example.com. DNSKEY         # signed?
```

### Symptoms

| Symptom | Cause in the code | Fix |
|---------|-------------------|-----|
| A name in an internal zone does not resolve on 8053 | The public listener does not serve internal zones (`ServeDNS`) | Query port 9053 |
| A name in no platform zone gets an upstream answer or SERVFAIL | No zone found: the query goes to `forward` if forwarders are set (`ServeDNS`) | Expected; add the zone if it should be local |
| A malformed name is not answered from a zone | `validateQuery` (`pkg/dns/parser.go`) failed; logged as `Invalid query` | Fix the query name |
| Editing a zone in the configuration file changes nothing | `processZone` (`pkg/dns/plugin.go`) saves a configured zone only when it is not already stored | Change the stored zone through the API |
| AXFR or IXFR gets REFUSED | Transfer disabled, no matching TSIG key, or a request signed with another algorithm than the key's ([Zone transfer (AXFR)](engineering.md#zone-transfer-axfr)) | Read the `Refusing zone transfer` reason |
| Validating resolvers return SERVFAIL for a zone with a DS at its parent | Answers carry no signatures ([Signatures in answers](engineering.md#signatures-in-answers)) | Remove the DS at the parent |
| A query for RRSIG returns expired signatures | Nothing re-signs on a schedule | Re-sign the zone ([Routine task: re-sign before signatures expire](#routine-task-re-sign-before-signatures-expire)) |
| `nsupdate` has no effect | DNS UPDATE is not implemented ([Dynamic updates](engineering.md#dynamic-updates)) | Change records through the API |
| A DNS API call answers Unavailable or 503 | The daemon has no `dns:` section ([api.md](api.md#5-status-and-error-mapping)) | Configure `dns:` |
| A REST DNS call answers 403 | `/api/v1/dns/**` needs the `admin` role ([api.md](api.md#4-authorization)) | Use an admin token |
| A zone call fails with `ErrUnauthorizedZoneAccess` | The zone's tenant is not the DNS service's ([Tenant check](engineering.md#tenant-check)) | Use the owning tenant's daemon |

#### Owner names in stored zones

A record answers its own name only ([resolution.md](resolution.md#name-matching)).
`processZone` seeds a zone once and then leaves it alone, so editing the
configuration file does not repair a zone that is already stored.

| Stored shape | Symptom | Repair |
|---|---|---|
| An apex record stored under a non-apex owner: `ns:` with `name: cp.example.com.` in an `example.com.` zone | `NS example.com.` answers nothing | Set the owner to `@` |
| A non-apex NS record whose owner holds nothing else in the zone | The name and everything below it is referred to the child nameservers with `AA=0` instead of answered | Set the owner to `@` if it was meant as the zone's own NS; keep it only if a real child zone is delegated there |

A non-apex NS owner that also holds an address, alias, MX, TXT, SRV, CAA or
TLSA record in the same zone is not read as a delegation (RFC 2181 §6.1: a cut
carries no other data at its owner).

Check what a zone stores, not what its configuration file says:

```bash
dig @127.0.0.1 -p 8053 example.com. NS +norecurse
dig @127.0.0.1 -p 8053 cp.example.com. A +norecurse
```

An `AA=0` reply with NS records in the authority section is a referral, not an
answer.

### Log messages

DNS logs go to the daemon's logger. `platformd --debug`
(`pkg/daemon/commands/root.go`) adds the debug-level lines.

| Message | Level | Code |
|---------|-------|------|
| `Inbound DNS query` | Info | `pkg/dns/plugin.go` |
| `Query response` | Info | `pkg/dns/plugin.go` |
| `Invalid query` | Warn | `pkg/dns/plugin.go` |
| `no zone found for query` | Debug | `pkg/dns/plugin.go` |
| `received public query for internal zone`, plus a high-severity security event | Error | `pkg/dns/plugin.go` |
| `Served zone transfer` | Info | `pkg/dns/axfr.go` |
| `Refusing zone transfer`, plus a medium-severity security event | Warn | `pkg/dns/axfr.go` |
| `unauthorized zone access` | Warn | `pkg/dns/service.go` |
| `SetDNSSECKeyStore returned an error on startup` | Warn | `pkg/dns/service.go` |

There are no DNS-specific logging keys and no separate DNS log file.

### Not available

No zone export or import, cache to flush,
signature-expiry monitor, emergency key rollover or key revocation, rate
limits, or performance keys exist.

---

## Where to go next

- [api.md](api.md) — every capability on every transport, and the gaps
- [engineering.md](engineering.md) — how the service is built
- [architecture.md](architecture.md) — how zones, DNSSEC and the resolver compose
- [DNSSEC signing](engineering.md#dnssec-signing), [DNSSEC key rollover](engineering.md#dnssec-key-rollover),
  [DANE and TLSA records](engineering.md#dane-and-tlsa-records), [Encrypted DNS (DoT and DoH)](engineering.md#encrypted-dns-dot-and-doh) — deep dives
