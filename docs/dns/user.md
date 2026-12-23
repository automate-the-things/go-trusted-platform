# DNS — Using It

> **Status: REFERENCE** · Last verified: 2026-12-23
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

Creating a zone under a name that exists replaces that zone and its records.
List the zones first, and use update to change a zone's TTL or description.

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
of a zone and a relative name. [api-reference-mcp.md](api-reference-mcp.md)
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

## Where to go next

- [api.md](api.md) — every capability on every transport, and the gaps
- [engineering.md](engineering.md) — how the service is built
- [architecture.md](architecture.md) — how zones, DNSSEC and the resolver compose
- [dnssec.md](dnssec.md), [dnssec-rollover.md](dnssec-rollover.md),
  [dane.md](dane.md), [dot-doh.md](dot-doh.md) — deep dives
