# DNS — API

> **Status: NORMATIVE** · Scope: DNS routes on every transport · Last verified: 2026-10-26
> Conflicts with this document are defects. Fix them here first.
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. The six transports

`sdk/go/protocol.go` declares six: `ProtocolEmbedded`, `ProtocolUnix`,
`ProtocolGRPC`, `ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`. **Unix is gRPC
over a Unix domain socket**, so gRPC and Unix share a column.
`ServiceRegistry.DNS` carries the service in-process.

**One backend serves every transport.** platformd starts one DNS service from
the `dns:` section. gRPC, Unix and embedded share one `DNSServiceServer` over
it (`Daemon.DNSGRPCServiceServer`, `pkg/api/daemon/daemon.go`). REST calls
that same `DNSServiceServer` and serves its proto messages in protojson, so a
REST body is the gRPC message (#445). The SDK-mapped QUIC operations and MCP's
newer tools go through the same `DNSServiceServer`; QUIC's flat-wire operations
and MCP's older tools call the same `*dns.Service`. With no `dns:` section there is no backend,
and every transport answers the not-configured error (§5).

gRPC: `DNSService`, 13 RPCs (`pkg/api/grpc/proto/platform_dns.proto`).
REST: base path `/api/v1/dns` (`pkg/webservice/v1/rest/dns/router.go`).
QUIC: top-level opcodes `0x20`–`0x2C`, and the DNS category `OpDNSCategory`
(`0x61`) for operations past that full block: the sub-opcode (`0x30`–`0x3F`)
is `payload[0]`, as under the Gateway category `0x2F`
(`sdk/go/wire/quicwire/dns_opcodes.go`). `0x2B` and `0x2D` are retired
and stay do-not-reuse — see §2.
MCP: **two parallel tool families** — see §3.

---

## 2. Capability matrix

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Create zone | `POST /api/v1/dns/zones` | `CreateZone` | `OpDNSAddZone` (`0x25`) | `dns_create_zone`, `dns_zone_create` | ✅ |
| List zones | `GET /api/v1/dns/zones` | `ListZones` | `OpDNSListZones` (`0x28`) | `dns_list_zones`, `dns_zone_list` | ✅ |
| Get zone | `GET /api/v1/dns/zones/{zone}` | `GetZone` | `OpDNSGetZone` (`0x27`), daemon only (†) | `dns_zone_get` | ✅ |
| Update zone | `PUT /api/v1/dns/zones/{zone}` | `UpdateZone` | `OpDNSCategory` (`0x61`) / `OpDNSUpdateZone` (`0x30`) | `dns_zone_update` | ✅ |
| Delete zone | `DELETE /api/v1/dns/zones/{zone}` | `DeleteZone` | `OpDNSDeleteZone` (`0x26`) | `dns_delete_zone`, `dns_zone_delete` | ✅ |
| Add record | `POST /api/v1/dns/zones/{zone}/records` | `AddRecord` | `OpDNSAddRecord` (`0x20`) | `dns_add_record`, `dns_record_create` | ✅ |
| List records | `GET /api/v1/dns/zones/{zone}/records` | `ListRecords` | `OpDNSListRecords` (`0x24`) | `dns_list_records`, `dns_record_list` | ✅ |
| Get record | `GET /api/v1/dns/zones/{zone}/records/{type}/{name}` | `MISSING — docs/13 G7` | `OpDNSGetRecord` (`0x23`) | `dns_get_record`, `dns_record_get` | — |
| Update record | `PUT /api/v1/dns/zones/{zone}/records` | `UpdateRecord` | `OpDNSUpdateRecord` (`0x22`), daemon only (†) | `dns_record_update` | ✅ |
| Delete record | `DELETE /api/v1/dns/zones/{zone}/records/{type}/{name}` | `DeleteRecord` | `OpDNSDeleteRecord` (`0x21`) | `dns_delete_record`, `dns_record_delete` | ✅ |
| Sign zone | `POST /api/v1/dns/zones/{zone}/sign` | `SignZone` | `MISSING — docs/13 G7` | `dns_zone_sign` | ✅ |
| DNSSEC status | `GET /api/v1/dns/zones/{zone}/dnssec` | `GetDNSSECStatus` | `MISSING — docs/13 G7` | `dns_zone_dnssec_status` | ✅ |
| Resolve | `GET /api/v1/dns/resolve?fqdn={fqdn}&type={type}` | `Resolve` | `OpDNSResolve` (`0x29`) | `dns_resolve`, `dns_lookup` | ✅ |
| Reverse lookup | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | — |
| Register | `POST /api/v1/dns/register` | `Register` | `MISSING — docs/13 G7` | `dns_register` | ✅ |
| Get DNS config | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `OpDNSGetConfig` (`0x2A`) | `MISSING — docs/13 G7` | — |
| DNS metrics | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `OpDNSGetMetrics` (`0x2C`) | `MISSING — docs/13 G7` | — |

(†) The daemon serves the opcode on its flat wire (`pkg/api/daemon/quic_dns.go`),
but the SDK QUIC adapter does not map `GetZone` or `UpdateRecord`
(`sdk/go/transport/quic/adapter.go`), so an SDK or `platformctl` call
over QUIC fails. The same is true of get record, which has no SDK method at all.

Three shapes stand out:

- **DNSSEC — signing and status — has no QUIC opcode.** REST, gRPC, MCP
  (`dns_zone_sign`, `dns_zone_dnssec_status`) and embedded carry it.
- **Two operational reads are QUIC-only**: get config and metrics. An operator
  on REST cannot read DNS metrics.
- **There is no update-config or flush-cache verb on any transport.**
  `DNSService` has no runtime config setter,
  and the platform's DNS server keeps no cache. The only cache is the dnsmasq
  local forwarder's (`cache-size`, `pkg/dns/resolver.go`), which no platform
  API controls. `OpDNSUpdateConfig` (`0x2B`) and `OpDNSFlushCache` (`0x2D`) are
  retired; the wire refuses both bytes as unclassified
  (`StatusPermissionDenied`). They are do-not-reuse: a new DNS verb takes a
  sub-opcode under `OpDNSCategory` (`0x61`), never `0x2B` or `0x2D`. A flush verb needs a dnsmasq
  control path in the DNS service layer, served on every transport.

`DELETE /api/v1/dns/zones/{zone}/records/{type}/{name}` keys a record by type
and name in the path, so a record with the same name in two types is deleted
independently — that is the intended granularity. `GET` on the same path
returns that one record (404 when the zone holds no record of that type and
name); `GET /api/v1/dns/zones/{zone}/records` lists the zone, optionally
filtered by `?type=`. The two are distinct routes with distinct answers.

The SDK REST client (`sdk/go/transport/rest/dns.go`) calls these routes with
the zone, record type and record name in the path and query, and sends the
rest of the request message as protojson; the type travels as its mnemonic
(`A`, `AAAA`, `MX`). A call missing a value its path needs — a zone, or a
record's type or name — is refused with `InvalidArgument` before it is sent.
The reply is the RPC's response message, decoded as it is on gRPC. Get record is served on REST, and on MCP by
`dns_record_get` from `ListRecords` (§3). The SDK cannot call it, because
`DNSService` declares no `GetRecord` rpc (docs/13 G7).

`GET /api/v1/dns/resolve` answers from managed zones only, exactly as gRPC
`Resolve` does — both call `dns.ResolveName`: `fqdn` is required (400 without
it) and the longest managed zone suffix answers with only the records the name
owns, filtered by `type`. A name with no managed zone is a 200 with no records
and `authoritative: false`; a name inside one with no such records is a 200
with no records and `authoritative: true`. A `type` resolution does not serve
is a 400 (gRPC `InvalidArgument`). See
[resolution.md](resolution.md#api-resolve).

---

## 3. The MCP surface is duplicated

**Read this before writing an MCP client.**

Twenty-two DNS tool names exist for fourteen capabilities, in two families:

| Older family (`pkg/api/mcp/tools.go`) | Newer family (`pkg/api/mcp/dns_tools.go`) |
|---|---|
| `dns_create_zone` | `dns_zone_create` |
| `dns_list_zones` | `dns_zone_list` |
| `dns_delete_zone` | `dns_zone_delete` |
| — | `dns_zone_get`, `dns_zone_update` |
| `dns_add_record` | `dns_record_create` |
| `dns_list_records` | `dns_record_list` |
| `dns_get_record` | `dns_record_get` |
| `dns_delete_record` | `dns_record_delete` |
| — | `dns_record_update` |
| `dns_resolve` | `dns_lookup` |
| — | `dns_zone_sign`, `dns_zone_dnssec_status` |
| — | `dns_register` |

**Both families are in the authorization map, under `dns:*` scopes.** The older
family's permissions are listed in `pkg/api/mcp/tool_permissions.go` (`dns_add_record` →
`dns:write`, `dns_create_zone` → `dns:write`, `dns_delete_zone` →
`dns:delete`, `dns_resolve` → `dns:read`, and four more).

The newer family is bound to the gRPC `DNSService` servicer (#304). Each tool
decodes its arguments into the RPC's request message and calls the RPC over the
daemon's DNS service. It returns the response with proto field names and
requires the RPC's scope (`dnsTools`, `pkg/api/mcp/dns_tools.go`). The tool
therefore answers and fails as gRPC does: the gRPC status passes through, so
`NotFound` and `InvalidArgument` keep their class on the wire.

- **Arguments.** The arguments are the request message in its JSON form.
  `dns_record_create` takes `zone_name` and a `record` such as
  `{"type": "RECORD_TYPE_A", "a": {"name": "www", "value": "192.0.2.1", "ttl": 300}}`.
  An argument the request does not have is `InvalidArgument`.
- **`dns_record_get` has no RPC**, because `DNSService` declares no `GetRecord`.
  It lists the zone's records of `type` and returns the one named `name`, as
  REST's `GET …/records/{type}/{name}` does. When none matches it returns
  `NotFound` (`ErrDNSRecordNotFound`). It requires `dns:read`, the scope of
  `ListRecords`.
- **There is no reverse lookup tool.** No transport serves a reverse lookup and
  the record set has no PTR type.
- **No DNS service.** With no `dns:` section, every tool in both families
  returns `Unavailable` (§5).

`dns_create_zone` and `dns_zone_create` need the same scope.

**The Go SDK's MCP transport calls the newer family.** Its route table
(`dnsToolMap`, `sdk/go/transport/mcp/dns.go`) sends each of the 13
`DNSService` methods to its newer tool, with the request and the reply in
their proto JSON form — `CreateZone` to `dns_zone_create`, `Resolve` to
`dns_lookup`, `SignZone` to `dns_zone_sign`. The older tools take FQDN-shaped
arguments no request message carries, so the SDK never calls them.

Which family is canonical, and whether the other is removed or aliased, is
still open.

---

## 4. Authorization

Platform tokens carry an `scp` claim as `"<resource>:<action>"`. Both catalogs
are **default-deny** ([`docs/auth/architecture.md`](../auth/architecture.md)).

**`DNSService` is fully scoped on gRPC** with 13 methods mapped, resource
`dns`, actions `read`/`write`/`delete`.

On MCP, the eight older-family tools in §3 carry a permission. So do all fourteen
newer-family tools, each with its gRPC method's scope.

The tenant is the DNS service's own. `DNSService` carries no caller tenant on
gRPC: it acts in the tenant the daemon configured the DNS service with, and a
zone of another tenant is `NotFound`. The MCP tools call the same servicer, so
they behave identically and add no tenant binding of their own. Platform-wide
catalog totals are in
[`docs/daemon/api.md`](../daemon/api.md) §5.

### REST is gated on the `admin` role (#165)

`/api/v1/dns/**` requires an authenticated caller holding `admin` — zone and
record CRUD and DNSSEC signing. Reads are gated with the writes: a zone's
contents are the platform's internal name map, and enumerating it is
reconnaissance even when nothing is changed.

This changes the REST position only. The gRPC, Unix, MCP and embedded
positions described above are unchanged. See
[`docs/auth/architecture.md`](../auth/architecture.md) §6c.

---

## 5. Status and error mapping

| QUIC byte | Name | REST | DNS cause |
|---|---|---|---|
| `0x00` | `StatusOK` | 200 | — |
| `0x01` | `StatusInvalidRequest` | 400 | Malformed zone or record |
| `0x02` | `StatusNotFound` | 404 | Unknown zone or record |
| `0x03` | `StatusUnauthorized` | 401 | Token invalid |
| `0x04` | `StatusInternalError` | 500 | Resolver or key-store failure |
| `0x06` | `StatusAlreadyExists` | 409 | `ErrZoneAlreadyExists`: create zone of a name that is already a zone, whichever tenant holds it (gRPC `ALREADY_EXISTS`, REST 409 on `POST /api/v1/dns/zones`; the stored zone is unchanged), and `Register` of a taken name |
| `0x07` | `StatusPermissionDenied` | 403 | Missing `dns:*` scope |
| `0x09` | `StatusInvalidArgument` | 400 | A required field is empty, `ErrRecordTypeNotSupported`, or a record value that is refused (below) |
| `0x0A` | `StatusUnavailable` | 503 | No DNS backend: the daemon has no `dns:` section |

With no backend, every DNS call answers the not-configured error before it
reads its input, so an empty request is `Unavailable`, not `InvalidArgument`.
gRPC, Unix and embedded answer `Unavailable` with an `ErrorInfo` reason
`SERVICE_NOT_CONFIGURED`, metadata `service=dns` (`ErrDNSServiceNotAvailable`,
`pkg/api/daemon/errors.go`); REST answers 503 with `reason`
`SERVICE_NOT_CONFIGURED`; QUIC answers `0x0A`; MCP answers `Unavailable`.

Records are checked the same way on every transport before the zone changes
(`pkg/dns/record_validate.go`). `InvalidArgument` (QUIC `0x09`, REST 400)
covers a record with no name (`ErrRecordNameRequired`), an A value that is
not an IPv4 address (`ErrInvalidIPv4Address`), an AAAA value that is not an
IPv6 address, IPv4-mapped included (`ErrInvalidIPv6Address`), and a TLSA
certificate usage above 3 (`ErrInvalidTLSAUsage`, RFC 7218 §2.1). `NotFound`
(QUIC `0x02`, REST 404) is the answer to an update or delete of a record the
zone does not hold (`ErrRecordNotFound`); neither changes the zone. An update
checks the new record before it removes the old one, so a refused update
keeps the old record.

`ErrNoResolverServers`, `ErrInvalidResolverAddress`,
`ErrInvalidResolverPort`, `ErrZoneSubdomainsNoInternalServer` and
`ErrZoneSubdomainsNoNetworkZones` are **load-time** errors — the service does not
start rather than answering requests badly.

---

## 6. Zone registration has no ownership check

`Register` (`POST /api/v1/dns/register`, `DNSService.Register`) creates a zone
after checking only that the name is not taken. Domain ownership verification is
explicitly deferred in the code (`Service.register` in `pkg/dns/service.go`, blocked on the IAM
domain-ownership model).

**Before enabling `allow-external-registration`, read
[engineering.md](engineering.md) §3.2.** On an externally reachable authoritative
server, this route lets a caller claim any unclaimed zone name.

---

## REST reference

The `/api/v1/dns` routes as served by `pkg/webservice/v1/rest/dns/`. The
cross-transport matrix and authorization are [api.md](api.md).

| Property | Value |
|----------|-------|
| Base Path | `/api/v1/dns` |
| Port | 8443 |
| Content-Type | `application/json` |
| Authorization | webservice: authenticated caller holding the `admin` role, on every route; daemon REST listener: the `dns:read`, `dns:write` or `dns:delete` scope the gRPC catalog gives the rpc ([daemon api.md](../daemon/api.md)) |

Every route serves the `DNSService` proto messages
(`pkg/api/grpc/proto/platform_dns.proto`) in protojson, the shape gRPC and the
SDK carry: the handlers decode the RPC's request message and call the same
`DNSServiceServer` gRPC does (`Daemon.DNSGRPCServiceServer`). Field names are
lowerCamelCase (`zoneName`, `aRecords`); the proto names (`zone_name`) are
accepted on input. Enums are their names (`RECORD_TYPE_A`). Unknown fields are
ignored. Every field is emitted, so an empty list is `[]`, never absent.

Every response is the platform envelope; the bodies below are its `payload`:

```json
{"code": 200, "error": "", "success": true, "payload": { ... }}
```

### Routes

| Method | Path | RPC | Request from the path and query |
|--------|------|-----|------|
| `POST` | `/zones` | `CreateZone` | — |
| `GET` | `/zones` | `ListZones` | `internal`, `public`, `page`, `page_size` |
| `GET` | `/zones/{zone}` | `GetZone` | `name` |
| `PUT` | `/zones/{zone}` | `UpdateZone` | `name` |
| `DELETE` | `/zones/{zone}` | `DeleteZone` | `name` |
| `POST` | `/zones/{zone}/records` | `AddRecord` | `zoneName` |
| `PUT` | `/zones/{zone}/records` | `UpdateRecord` | `zoneName` |
| `GET` | `/zones/{zone}/records` | `ListRecords` | `zoneName`, `type`, `page`, `page_size` |
| `GET` | `/zones/{zone}/records/{type}/{name}` | — (one `Record`, from `ListRecords`) | |
| `DELETE` | `/zones/{zone}/records/{type}/{name}` | `DeleteRecord` | `zoneName`, `type`, `name` |
| `GET` | `/resolve` | `Resolve` | `fqdn`, `type` |
| `POST` | `/zones/{zone}/sign` | `SignZone` | `zoneName` |
| `GET` | `/zones/{zone}/dnssec` | `GetDNSSECStatus` | `zoneName` |
| `POST` | `/register` | `Register` | — |

The path and query values overwrite the body's. A `type` in the path or query
is a mnemonic (`A`, `AAAA`, `MX`) or an enum name (`RECORD_TYPE_A`), in any
case; any other value is a 400.

### Zones

#### CreateZone

```http
POST /api/v1/dns/zones
```

`CreateZoneRequest`:

```json
{
  "name": "myzone.internal.",
  "ttl": 3600,
  "description": "My zone",
  "internal": true,
  "soa": {
    "name": "myzone.internal.",
    "mname": "ns1.myzone.internal.",
    "rname": "hostmaster.myzone.internal.",
    "serial": 1,
    "refresh": 86400,
    "retry": 7200,
    "expire": 86400,
    "minimumTtl": 3600,
    "ttl": 3600
  },
  "nsRecords": [
    {"name": "myzone.internal.", "value": "ns1.myzone.internal.", "ttl": 3600}
  ]
}
```

Only `name` is required. The response is `CreateZoneResponse`,
`{"status": {"success": true, "message": "..."}, "zone": { ... }}`. A
name that is already a zone answers 409, whichever tenant holds it, and the
stored zone is unchanged.

A `Zone` is `id`, `name`, `ttl`, `description`, `internal` and `records`, a
`RecordSet`: `soa` plus one list per type (`aRecords`, `aaaaRecords`,
`cnameRecords`, `mxRecords`, `nsRecords`, `txtRecords`, `srvRecords`,
`caaRecords`, `tlsaRecords`, `dnskeyRecords`, `dsRecords`, `rrsigRecords`,
`nsecRecords`, `nsec3Records`, `nsec3paramRecords`). `records` and `soa` are
always present; a zone with no SOA has empty strings and zeros in `soa`. The
three NSEC lists are always `[]`: the server does not fill them. The zone
carries no timestamps.

#### ListZones

```http
GET /api/v1/dns/zones?internal=true&page=1&page_size=50
```

`internal=true` sets `internalOnly`, `public=true` sets `publicOnly`.
`page` (from 1) and `page_size` page the matching zones; without a
`page_size` every zone comes back as one page.

```json
{
  "zones": [
    {"id": "1234567890", "name": "example.internal.", "ttl": 3600, "description": "", "internal": true, "records": { ... }}
  ],
  "pagination": {"page": 1, "pageSize": 50, "totalPages": 1, "totalItems": "1"}
}
```

`id` and `totalItems` are 64-bit, so protojson writes them as strings.

#### GetZone, UpdateZone, DeleteZone

`GET /api/v1/dns/zones/{zone}` returns `GetZoneResponse`, `{"zone": { ... }}`.

`PUT /api/v1/dns/zones/{zone}` takes `UpdateZoneRequest`,
`{"ttl": 7200, "description": "..."}`, and returns `{"status", "zone"}`. A `ttl`
of 0 or an empty `description` leaves the stored value as it is, so a
description cannot be cleared.

`DELETE /api/v1/dns/zones/{zone}` returns
`{"status": {"success": true, "message": "zone deleted successfully"}}`.

### Records

A `Record` names its type and carries the record under that type's key:

```json
{"type": "RECORD_TYPE_A", "a": {"name": "server01", "value": "192.0.2.100", "ttl": 3600}}
```

```json
{"type": "RECORD_TYPE_MX", "mx": {"name": "@", "value": "mail.example.internal.", "priority": 10, "ttl": 3600}}
```

```json
{"type": "RECORD_TYPE_SRV", "srv": {"name": "_ldap._tcp", "target": "ldap.example.internal.", "port": 389, "priority": 10, "weight": 100, "ttl": 3600}}
```

```json
{"type": "RECORD_TYPE_TLSA", "tlsa": {"name": "_443._tcp.www", "usage": 3, "selector": 1, "matchingType": 1, "data": "<hex digest>", "ttl": 3600}}
```

The keys are `a`, `aaaa`, `cname`, `mx`, `ns`, `txt`, `srv`, `caa` and `tlsa`.

#### AddRecord, UpdateRecord

`POST /api/v1/dns/zones/{zone}/records` takes `AddRecordRequest`,
`{"record": { ... }}`. `PUT /api/v1/dns/zones/{zone}/records` takes
`UpdateRecordRequest`, `{"oldRecord": { ... }, "newRecord": { ... }}`: the old
record is matched by type and name and replaced. Both return
`{"status", "zone"}` with the updated zone.

#### ListRecords, GetRecord, DeleteRecord

`GET /api/v1/dns/zones/{zone}/records` returns `ListRecordsResponse`,
`{"records": [ ... ], "pagination": { ... }}`; `?type=A` filters and `page`
and `page_size` page as for ListZones.

`GET /api/v1/dns/zones/{zone}/records/{type}/{name}` returns that one
`Record`, or 404 when the zone holds no record of that type and name.
`DNSService` has no `GetRecord` rpc, so this route reads `ListRecords`.

`DELETE /api/v1/dns/zones/{zone}/records/{type}/{name}` removes it and returns
`{"status", "zone"}` with the updated zone.

### Resolution

```http
GET /api/v1/dns/resolve?fqdn={fqdn}&type={type}
```

`fqdn` is required (400 without it); `type` is optional and filters. The
longest managed zone suffix of `fqdn` answers with only the records `fqdn`
owns ([resolution.md](resolution.md#api-resolve)). `records` is `[]` when
nothing matches: `authoritative` is then `true` inside a managed zone and
`false` outside every one. A `type` resolution does not serve is a 400.

```json
{
  "records": [
    {"type": "RECORD_TYPE_A", "a": {"name": "ns1", "value": "192.0.2.10", "ttl": 3600}}
  ],
  "authoritative": true
}
```

### DNSSEC

`POST /api/v1/dns/zones/{zone}/sign` signs the zone and returns
`{"status", "zone"}`. `GET /api/v1/dns/zones/{zone}/dnssec` returns
`{"status": {"enabled", "zoneSigned", "keys", "dsRecords", "algorithm", "keySize"}}`.
`enabled` says whether DNSSEC is on in the configuration, and `zoneSigned`
whether the zone holds a DNSKEY record. The server does not fill the top-level
`algorithm` and `keySize`; read the algorithm from each entry of `keys`.

### Registration

```http
POST /api/v1/dns/register
```

```json
{"fqdn": "newhost.example.internal", "ip": "192.0.2.50"}
```

Returns `{"status": {"success": true, "message": "registration successful"}, "zone": { ... }}`.
When the name lies directly in the configured internal or public zone, the
server adds an A or AAAA record to that zone. For any other name it creates a
new zone, with an SOA record, an NS record, and address records for the zone
itself, `ns1` and the host. A zone made this way has `internal` set to `true`.
Which names may be registered is set by the `allow-*registration` keys
([configuration.md](configuration.md)).

### Errors

On failure the envelope carries `success: false`, `code` set to the HTTP
status and `error` set to the message.

| Status | Cause |
|--------|-------|
| 400 | Malformed body, missing zone name, record type, record name, `fqdn` or `ip`, an unsupported record type, or an FQDN or IP that registration refuses |
| 401 | Not authenticated |
| 403 | Caller lacks the `admin` role, or (daemon REST listener) is bound to a tenant other than the DNS backend's tenant; the request never reaches the DNS service, and with no backend tenant configured only an untenanted caller is served |
| 404 | Unknown zone or record |
| 409 | CreateZone or Register of a zone name that is taken, or a registration of a kind the configuration does not allow |
| 500 | Store, signing or registration failure |
| 503 | No DNS backend: the daemon has no `dns:` section. The body carries `reason` `SERVICE_NOT_CONFIGURED` and `service` `dns` |

### curl Examples

```bash
# List zones
curl https://platform.example.com:8443/api/v1/dns/zones \
  -H "Authorization: Bearer $TOKEN"

# Add a record
curl -X POST https://platform.example.com:8443/api/v1/dns/zones/myzone.internal./records \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"record":{"type":"RECORD_TYPE_A","a":{"name":"server01","value":"192.0.2.100","ttl":3600}}}'

# Resolve
curl "https://platform.example.com:8443/api/v1/dns/resolve?fqdn=ns1.example.internal.&type=A" \
  -H "Authorization: Bearer $TOKEN"
```

---

## gRPC reference

The `DNSService` gRPC surface as declared in
`pkg/api/grpc/proto/platform_dns.proto`. The cross-transport matrix is
[api.md](api.md).

| Property | Value |
|----------|-------|
| Service | `platform.v1.DNSService` |
| Port | 10443 |
| Transport | TCP with TLS (the Unix socket carries the same service, see [Unix socket reference](#unix-socket-reference)) |
| Go package | `github.com/jeremyhahn/go-trusted-platform/sdk/go/gen` (`platformv1`) |

### Service Definition

```protobuf
service DNSService {
  // Zone operations
  rpc CreateZone(CreateZoneRequest) returns (CreateZoneResponse);
  rpc GetZone(GetZoneRequest) returns (GetZoneResponse);
  rpc UpdateZone(UpdateZoneRequest) returns (UpdateZoneResponse);
  rpc DeleteZone(DeleteZoneRequest) returns (DeleteZoneResponse);
  rpc ListZones(ListZonesRequest) returns (ListZonesResponse);

  // Record operations
  rpc AddRecord(AddRecordRequest) returns (AddRecordResponse);
  rpc DeleteRecord(DeleteRecordRequest) returns (DeleteRecordResponse);
  rpc UpdateRecord(UpdateRecordRequest) returns (UpdateRecordResponse);
  rpc ListRecords(ListRecordsRequest) returns (ListRecordsResponse);

  // DNSSEC operations
  rpc SignZone(SignZoneRequest) returns (SignZoneResponse);
  rpc GetDNSSECStatus(GetDNSSECStatusRequest) returns (GetDNSSECStatusResponse);

  // Resolution
  rpc Resolve(ResolveRequest) returns (ResolveResponse);

  // Registration
  rpc Register(RegisterRequest) returns (RegisterResponse);
}
```

There is no `GetRecord` rpc: list the zone's records with a `type` and pick
the name ([api.md](api.md) §2). There is no separate TLSA rpc: add a `Record`
of type `RECORD_TYPE_TLSA`.

### Requests and Responses

| RPC | Request fields | Response fields |
|-----|----------------|-----------------|
| `CreateZone` | `name`, `ttl`, `description`, `internal`, `soa`, `ns_records` | `status`, `zone` |
| `GetZone` | `name` | `zone` |
| `UpdateZone` | `name`, `ttl`, `description` | `status`, `zone` |
| `DeleteZone` | `name` | `status` |
| `ListZones` | `internal_only`, `public_only`, `pagination` | `zones`, `pagination` |
| `AddRecord` | `zone_name`, `record` | `status`, `zone` |
| `DeleteRecord` | `zone_name`, `type`, `name` | `status`, `zone` |
| `UpdateRecord` | `zone_name`, `old_record`, `new_record` | `status`, `zone` |
| `ListRecords` | `zone_name`, `type`, `pagination` | `records`, `pagination` |
| `SignZone` | `zone_name` | `status`, `zone` |
| `GetDNSSECStatus` | `zone_name` | `status` (`enabled`, `zone_signed`, `keys`, `ds_records`, and `algorithm` and `key_size`, which the server does not fill) |
| `Resolve` | `fqdn`, `type` | `records`, `authoritative` |
| `Register` | `fqdn`, `ip` | `status`, `zone` |

`ListZones` and `ListRecords` page the same way: `pagination.page_size` 0
answers every item as one page, `pagination.page` 0 is page 1, a page past the
end answers none, and the response `pagination` always carries `total_items`
and `total_pages`. Unix, QUIC and the MCP list tools share this servicer, so
they page identically.

### Records

A `Record` is a `RecordType` plus a `oneof` body:

```protobuf
message Record {
  RecordType type = 1;
  oneof record {
    ARecord a = 2;
    AAAARecord aaaa = 3;
    CNAMERecord cname = 4;
    MXRecord mx = 5;
    NSRecord ns = 6;
    TXTRecord txt = 7;
    SRVRecord srv = 8;
    CAARecord caa = 9;
    TLSARecord tlsa = 10;
  }
}
```

`RecordType` runs from `RECORD_TYPE_A` (1) to `RECORD_TYPE_NSEC3PARAM` (16).
A zone's `RecordSet` carries `soa` and one repeated field per type
(`a_records`, `aaaa_records`, `tlsa_records`, …). Of the DNSSEC types the
server fills `dnskey_records`, `ds_records` and `rrsig_records`; it leaves
`nsec_records`, `nsec3_records` and `nsec3param_records` empty. `ListRecords`
returns the nine types a `Record` can hold, and no records for the other
types.

### Example

```go
import (
    "crypto/tls"

    platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
    "google.golang.org/grpc"
    "google.golang.org/grpc/credentials"
)

conn, err := grpc.NewClient("localhost:10443",
    grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
if err != nil {
    return err
}
client := platformv1.NewDNSServiceClient(conn)

_, err = client.AddRecord(ctx, &platformv1.AddRecordRequest{
    ZoneName: "example.internal.",
    Record: &platformv1.Record{
        Type: platformv1.RecordType_RECORD_TYPE_A,
        Record: &platformv1.Record_A{
            A: &platformv1.ARecord{Name: "server01", Value: "192.0.2.10", Ttl: 300},
        },
    },
})
```

### Errors

Status codes follow [api.md](api.md) §5: `NOT_FOUND` for an unknown zone or
record (including a zone of another tenant), `INVALID_ARGUMENT` for a malformed request or unsupported record type,
`PERMISSION_DENIED` for a missing `dns:*` scope. `Register` answers
`ALREADY_EXISTS` for a zone name that is taken, `FAILED_PRECONDITION` when the
configuration does not allow the registration, and `INVALID_ARGUMENT` for a
malformed FQDN or IP or one that does not fit the zone (`registerStatus`).
`CreateZone` answers `ALREADY_EXISTS` for a taken name too, and leaves the
stored zone unchanged.

With no `dns:` section the answer is `UNAVAILABLE` with an `ErrorInfo` detail,
reason `SERVICE_NOT_CONFIGURED` and metadata `service=dns`. Every method checks
for the backend before it reads the request, so an empty request answers
`UNAVAILABLE` too, not `INVALID_ARGUMENT`.

---

## QUIC reference

The DNS opcodes of the platform QUIC protocol, as handled by
`pkg/api/daemon/quic_dns.go` and `quic_dns_delegate.go`. Frame constants and
status bytes are [daemon/api.md](../daemon/api.md) §4; the cross-transport
matrix is [api.md](api.md).

| Property | Value |
|----------|-------|
| Port | 9444 (UDP, QUIC with TLS 1.3) |
| Opcodes | `0x20`–`0x2C` top level; the DNS category `0x61` with the sub-opcode (`0x30`–`0x3F`) in `payload[0]` |
| Payload | the platform codec (`quicwire.EncodePayload`), not HTTP/3 |

QUIC does not carry the REST routes. Each request is one opcode and one
encoded payload; each response is one status byte and one encoded payload.

### Opcodes

| Opcode | Name | Request | Response |
|--------|------|---------|----------|
| `0x20` | `OpDNSAddRecord` | `ZoneName`, `Record` | `AddRecordResponse` |
| `0x21` | `OpDNSDeleteRecord` | `DeleteRecordRequest` | `DeleteRecordResponse` |
| `0x22` | `OpDNSUpdateRecord` | `zone`, `name`, `record_type`, `value`, `ttl`, `priority` | `success`, `zone`, `name`, `timestamp` |
| `0x23` | `OpDNSGetRecord` | `zone`, `name`, `record_type` | `record`, `zone`, `timestamp` |
| `0x24` | `OpDNSListRecords` | `ListRecordsRequest` (`ZoneName`, `Type`, `Pagination`) | `Records`, `Pagination` |
| `0x25` | `OpDNSAddZone` | `CreateZoneRequest` | `CreateZoneResponse` |
| `0x26` | `OpDNSDeleteZone` | `DeleteZoneRequest` | `DeleteZoneResponse` |
| `0x27` | `OpDNSGetZone` | `zone` | `zone` (`id`, `name`, `ttl`, `description`, `internal`, `record_count`, `soa` (`name`, `mname`, `rname`, `serial`, `refresh`, `retry`, `expire`, `minimum_ttl`, `ttl`)), `timestamp` |
| `0x28` | `OpDNSListZones` | `ListZonesRequest`, or empty | `ListZonesResponse` |
| `0x29` | `OpDNSResolve` | `ResolveRequest` | `Records`, `Authoritative` |
| `0x2A` | `OpDNSGetConfig` | empty | `config` (`internal_domain`, `public_domain`, `dnssec_enabled`, `allow_registration`), `timestamp` |
| `0x2C` | `OpDNSGetMetrics` | empty | `metrics` (`zone_count`, `total_records`, `queries_total`, `cache_hits`, `cache_misses`, `dnssec_validated`, `forwarded_queries`), `timestamp` |

Under the DNS category `OpDNSCategory` (`0x61`), `payload[0]` is the
sub-opcode and `payload[1:]` the encoded gRPC request:

| Category / sub-opcode | Name | Request | Response |
|--------|------|---------|----------|
| `0x61` / `0x30` | `OpDNSUpdateZone` | `UpdateZoneRequest` (`Name`, `Ttl`, `Description`) | `UpdateZoneResponse` |

`0x2B` and `0x2D` are retired and refused ([api.md](api.md) §2), and stay
do-not-reuse. There is no QUIC opcode for sign zone, DNSSEC status or
register.

#### Two payload shapes

- **Delegated opcodes** (`0x20`, `0x21`, `0x24`–`0x26`, `0x28`, `0x29`) carry
  the gRPC request message under its Go field names (`ZoneName`, `Fqdn`,
  `Type`) and call the same `DNSService` servicer as gRPC
  ([gRPC reference](#grpc-reference)). A record is `Type` (the
  `RecordType` number) plus `Record` holding one of `A`, `Aaaa`, `Cname`,
  `Mx`, `Ns`, `Txt`, `Srv`, `Caa`, `Tlsa`:

  ```json
  {"ZoneName": "example.internal.",
   "Record": {"Type": 1, "Record": {"A": {"Name": "www", "Value": "192.0.2.10", "Ttl": 300}}}}
  ```

- **Daemon-native opcodes** (`0x22`, `0x23`, `0x27`, `0x2A`, `0x2C`) carry the
  flat snake_case fields in the table. `0x22` deletes the record and adds it
  again with `value`, which has the form the
  [older MCP tools](#older-family) take; `ttl` defaults to 3600, and
  `priority` is not read. In
  `0x22` and `0x23` `name` is the record's FQDN: `zone` is required, but the
  record is looked up by `name` alone.
- `0x2A` answers an empty `internal_domain` or `public_domain` when that
  server is not configured (`dns.internal` / `dns.public` absent). Its
  `allow_registration` is always `false`: the daemon does not fill it, so it
  does not show the `allow-*registration` keys.
- `0x2C` fills `zone_count` and `total_records` only. The other five counters
  are always 0.
- `0x23` returns A, AAAA, CNAME, MX, NS and TXT records. A stored record of
  another type answers `StatusNotImplemented`.

### Status bytes

| Status | DNS cause |
|--------|-----------|
| `0x00` OK | — |
| `0x01` InvalidRequest | payload does not decode |
| `0x09` InvalidArgument | a required field (`zone_name`, `record`, `name`, `fqdn`, `zone`, `record_type`, `value`) is empty |
| `0x02` NotFound | unknown zone or record |
| `0x04` InternalError | store failure |
| `0x07` PermissionDenied | missing `dns:*` scope |
| `0x0A` Unavailable | no `dns:` section: no DNS backend |

Delegated opcodes map the servicer's gRPC status as [api.md](api.md) §5 gives
it.

---

## MCP reference

The DNS tools of the platform MCP server (`pkg/api/mcp/`). Why there are two
tool families, and which transports carry what, is [api.md](api.md) §2–3.

| Property | Value |
|----------|-------|
| Protocol | JSON-RPC 2.0, `tools/call` |
| HTTP transport | `POST https://<host>:9445/mcp` (TLS only, no plaintext mode) |
| stdio transport | JSON-RPC over stdin/stdout |
| Result | `CallToolResult`; the output below is its text block ([daemon api.md](../daemon/api.md) §1 "MCP tool results") |
| Authorization | each tool requires a `dns:read`, `dns:write` or `dns:delete` scope |

Two DNS resources are readable with `resources/read`
(`registerResources` in `pkg/api/mcp/resources.go`): `platform://dns/zones` lists the zones,
and `platform://dns/zone/{zone}` returns one zone's records. Everything else is
a tool.

### Newer family (bound to `DNSService`)

Each tool decodes its arguments into the gRPC request message, in its proto
JSON form, and calls the RPC ([gRPC reference](#grpc-reference)).
The response carries proto field names; gRPC status codes pass through.

| Tool | RPC | Scope | Required arguments |
|------|-----|-------|--------------------|
| `dns_zone_create` | `CreateZone` | `dns:write` | `name` |
| `dns_zone_get` | `GetZone` | `dns:read` | `name` |
| `dns_zone_list` | `ListZones` | `dns:read` | — |
| `dns_zone_update` | `UpdateZone` | `dns:write` | `name` |
| `dns_zone_delete` | `DeleteZone` | `dns:delete` | `name` |
| `dns_record_create` | `AddRecord` | `dns:write` | `zone_name`, `record` |
| `dns_record_get` | `ListRecords`, filtered, every page | `dns:read` | `zone_name`, `type`, `name` |
| `dns_record_list` | `ListRecords` | `dns:read` | `zone_name` (optional `type`, `pagination`) |
| `dns_record_update` | `UpdateRecord` | `dns:write` | `zone_name`, `old_record`, `new_record` |
| `dns_record_delete` | `DeleteRecord` | `dns:delete` | `zone_name`, `name`, `type` (the tool schema does not mark `type` as required, but a call without it is `InvalidArgument`) |
| `dns_lookup` | `Resolve` | `dns:read` | `fqdn` |
| `dns_zone_sign` | `SignZone` | `dns:write` | `zone_name` |
| `dns_zone_dnssec_status` | `GetDNSSECStatus` | `dns:read` | `zone_name` |
| `dns_register` | `Register` | `dns:write` | `fqdn`, `ip` |

An argument the request message does not have is `InvalidArgument`.
`dns_record_get` has no RPC of its own: it lists the zone's records of `type`
and returns the one named `name`, or `NotFound`.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "dns_record_create",
    "arguments": {
      "zone_name": "example.internal.",
      "record": {"type": "RECORD_TYPE_A", "a": {"name": "www", "value": "192.0.2.10", "ttl": 300}}
    }
  }
}
```

### Older family

| Tool | Scope | Arguments |
|------|-------|-----------|
| `dns_create_zone` | `dns:write` | `zone` (required) |
| `dns_delete_zone` | `dns:delete` | `zone` (required) |
| `dns_list_zones` | `dns:read` | none |
| `dns_add_record` | `dns:write` | `name` (FQDN), `record_type`, `value` (required); `ttl` (default 300) |
| `dns_get_record` | `dns:read` | `name` (FQDN), `record_type` (required) |
| `dns_delete_record` | `dns:delete` | `name` (FQDN), `record_type` (required) |
| `dns_list_records` | `dns:read` | `zone` (required) |
| `dns_resolve` | `dns:read` | `name` (required); `record_type` (default `A`) |

The older tools take a record's FQDN, not a zone and a relative name.
`record_type` is one of A, AAAA, CNAME, MX, NS, TXT, SRV, CAA and TLSA, in any
case; any other type is `ErrRecordTypeNotSupported`. The `value` of A, AAAA,
CNAME, MX (the exchange), NS and TXT is stored as given. SRV, CAA and TLSA take
the RDATA in zone-file form (`10 5 5060 sip.example.com.`,
`0 issue "letsencrypt.org"`, `3 1 1 <hex>`). A value that does not parse is
`ErrInvalidRecordValue`. `dns_resolve` answers in the same forms
(`Service.AddRecord`, `pkg/dns/record_kinds.go`).
`dns_create_zone`, `dns_delete_zone`, `dns_add_record` and
`dns_delete_record` return `{"success": true}`; `dns_resolve` returns
`{"results": [...]}`; `dns_list_zones` returns `{"zones": [...]}`;
`dns_list_records` returns `{"records": [...]}`; `dns_get_record` returns the
record.

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "dns_resolve",
    "arguments": {"name": "www.example.internal.", "record_type": "A"}
  }
}
```

### Errors

Tool failures map as [api.md](api.md) §5 gives them. With no `dns:` section,
every tool in both families returns `Unavailable`.

---

## Unix socket reference

How to reach the DNS service over the local socket. The cross-transport
matrix is [api.md](api.md).

| Property | Value |
|----------|-------|
| Socket path | `/run/platformd.sock` (`platformd serve --socket-path`) |
| Protocol | gRPC over a Unix domain socket |
| Service | `platform.v1.DNSService`, as on TCP |
| Caller identity | the socket peer's credentials ([auth architecture](../auth/architecture.md)) |

The socket carries the gRPC service, not the REST routes and not HTTP/1.1.
Every RPC, message and status code is the one in
[gRPC reference](#grpc-reference); only the dial differs. `platformctl
--transport unix dns ...` drives the same calls ([cli.md](cli.md)).

### Go Client

```go
import (
    platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
    "google.golang.org/grpc"
    "google.golang.org/grpc/credentials/insecure"
)

conn, err := grpc.NewClient("unix:///run/platformd.sock",
    grpc.WithTransportCredentials(insecure.NewCredentials()))
if err != nil {
    return err
}
defer conn.Close()

client := platformv1.NewDNSServiceClient(conn)
zones, err := client.ListZones(ctx, &platformv1.ListZonesRequest{InternalOnly: true})
```

TLS is not used on the socket; access is the socket's file permissions plus
the peer credentials.

### grpcurl

```bash
grpcurl -plaintext -unix \
  -import-path pkg/api/grpc/proto -proto platform_dns.proto \
  -d '{"fqdn": "ns1.example.internal.", "type": "RECORD_TYPE_A"}' \
  /run/platformd.sock platform.v1.DNSService/Resolve
```

The daemon registers no gRPC server reflection, so `grpcurl` needs the proto.

### Errors

As on gRPC: [Errors](#errors-1) and
[api.md](api.md) §5.

---

## 7. Versioning

REST under `/api/v1`; gRPC package `platform.v1`. Nothing is formally
deprecated. The older MCP DNS tool family in §3 duplicates the newer one.
