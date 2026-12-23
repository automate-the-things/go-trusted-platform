# DNS Troubleshooting Guide

> **Status: REFERENCE** · Last verified: 2026-12-23
> Symptoms of the platform's DNS server (`pkg/dns`) and what causes them in the code. Checks use `dig`, `platformctl dns` ([cli.md](cli.md)) and the [DNS API](api.md).

## Quick checks

The public listener defaults to port 8053 and the internal one to 9053
([operations.md](operations.md#what-runs)).

```bash
dig @127.0.0.1 -p 8053 example.com. SOA            # public zone
dig @127.0.0.1 -p 9053 example.internal. SOA       # internal zone
dig @127.0.0.1 -p 8053 example.com. DNSKEY         # signed?
```

## Symptoms

| Symptom | Cause in the code | Fix |
|---------|-------------------|-----|
| A name in an internal zone does not resolve on 8053 | The public listener does not serve internal zones (`ServeDNS`) | Query port 9053 |
| A name in no platform zone gets an upstream answer or SERVFAIL | No zone found: the query goes to `forward` if forwarders are set (`ServeDNS`) | Expected; add the zone if it should be local |
| A malformed name is not answered from a zone | `validateQuery` (`pkg/dns/parser.go`) failed; logged as `Invalid query` | Fix the query name |
| Editing a zone in the configuration file changes nothing | `processZone` (`pkg/dns/plugin.go`) saves a configured zone only when it is not already stored | Change the stored zone through the API |
| AXFR or IXFR gets REFUSED | Transfer disabled, or no matching TSIG key ([zone-transfer.md](zone-transfer.md)) | Read the `Refusing zone transfer` reason |
| Validating resolvers return SERVFAIL for a zone with a DS at its parent | Answers carry no signatures ([dnssec.md](dnssec.md#signatures-in-answers)) | Remove the DS at the parent |
| A query for RRSIG returns expired signatures | Nothing re-signs on a schedule | Re-sign the zone ([operations.md](operations.md#routine-task-re-sign-before-signatures-expire)) |
| `nsupdate` has no effect | DNS UPDATE is not implemented ([dynamic-dns.md](dynamic-dns.md)) | Change records through the API |
| A DNS API call answers Unavailable or 503 | The daemon has no `dns:` section ([api.md](api.md#5-status-and-error-mapping)) | Configure `dns:` |
| A REST DNS call answers 403 | `/api/v1/dns/**` needs the `admin` role ([api.md](api.md#4-authorization)) | Use an admin token |
| A zone call fails with `ErrUnauthorizedZoneAccess` | The zone's tenant is not the DNS service's ([security.md](security.md#tenant-check)) | Use the owning tenant's daemon |

### Owner names in stored zones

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

## Log messages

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

## Not available

No zone export or import, cache to flush,
signature-expiry monitor, emergency key rollover or key revocation, rate
limits, or performance keys exist.

## See also

- [Operations](operations.md) · [Security](security.md) · [Resolution](resolution.md) · [Zone transfer](zone-transfer.md) · [API](api.md)
