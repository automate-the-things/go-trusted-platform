# DNS — CLI

> **Status: NORMATIVE** · Scope: DNS verbs in `platformctl` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

---

## The `platformctl dns` group

`platformctl dns` (`pkg/cli/commands/dns/`) drives the `DNSService` through the
SDK client, over the transport chosen with `--transport`; QUIC does not carry
every verb ([Transport coverage](#transport-coverage)). Each verb
calls exactly one RPC from `pkg/api/grpc/proto/platform_dns.proto`. The only
exception is `record get`, described below.

```
platformctl dns
├── zone     create | get | update | delete | list
├── record   add | update | delete | list | get
├── dnssec   sign | status
├── resolve  <fqdn>
└── register <fqdn> <ip>
```

Every verb runs with a 30-second deadline and takes the global flags:

| Flag | Type | Default | Environment variable |
|---|---|---|---|
| `--config`, `-c` | string | the user's `platformctl` config file | `PLATFORMCTL_CONFIG` |
| `--context` | string | the current context | `PLATFORMCTL_CONTEXT` |
| `--transport` | string: `unix`, `grpc`, `rest`, `quic`, `mcp`, `embedded` | the context's transport | `PLATFORMCTL_TRANSPORT` |
| `--server` | string | the context's server | `PLATFORMCTL_SERVER` |
| `--server-name` | string | empty | `PLATFORMCTL_SERVER_NAME` |
| `--output`, `-o` | string: `table`, `json`, `yaml` | `table` | `PLATFORMCTL_OUTPUT` |
| `--verbose`, `-v` | bool | `false` | — |
| `--no-color` | bool | `false` | `NO_COLOR` |

`table` is a human summary. `json` and `yaml` print the RPC's response
message in protojson form with proto field names (`zone_name`, `soa`,
`ds_records`). The REST and gRPC references therefore describe the same
document ([api.md](api.md)).

---

## Zones

| Verb | RPC | Flags |
|---|---|---|
| `zone create <zone>` | `CreateZone` | `--ttl` (3600), `--description`, `--internal`, `--ns` (repeatable), `--soa-mname`, `--soa-rname`, `--soa-serial` (1), `--soa-refresh` (86400), `--soa-retry` (7200), `--soa-expire` (86400), `--soa-minimum-ttl` (3600) |
| `zone get <zone>` | `GetZone` | — |
| `zone update <zone>` | `UpdateZone` | `--ttl`, `--description` |
| `zone delete <zone>` | `DeleteZone` | — |
| `zone list` | `ListZones` | `--internal-only` \| `--public-only`, `--page`, `--page-size` |

| Flag | Verb | Type | Default |
|---|---|---|---|
| `--ttl` | `create` | uint32, seconds | 3600 |
| `--ttl` | `update` | uint32, seconds | 0 |
| `--description` | `create`, `update` | string | empty |
| `--internal` | `create` | bool | `false` |
| `--ns` | `create` | string list | empty |
| `--soa-mname`, `--soa-rname` | `create` | string | empty |
| `--soa-serial` | `create` | uint32 | 1 |
| `--soa-refresh` | `create` | uint32, seconds | 86400 |
| `--soa-retry` | `create` | uint32, seconds | 7200 |
| `--soa-expire` | `create` | uint32, seconds | 86400 |
| `--soa-minimum-ttl` | `create` | uint32, seconds | 3600 |
| `--internal-only`, `--public-only` | `list` | bool | `false` |
| `--page`, `--page-size` | `list` | uint32 | 0 |

`zone update` leaves the TTL unchanged at 0 and the description unchanged when
empty. `zone create` sends an SOA only when `--soa-mname` or `--soa-rname` is set.
Without either, the zone is stored with no SOA: its negative answers cite none,
and a zone transfer of it is refused. Creating a name that is already a zone
fails and leaves the stored zone unchanged. `--internal-only` and
`--public-only` cannot be combined. Pagination is sent only when `--page` or
`--page-size` is greater than zero.

```sh
platformctl dns zone create example.test. --soa-mname ns1.example.test. \
    --soa-rname hostmaster.example.test. --ns ns1.example.test.
platformctl dns zone get example.test.
platformctl dns zone update example.test. --ttl 7200 --description "Test zone"
platformctl dns zone list --internal-only -o json
platformctl dns zone delete example.test.
```

---

## Records

| Verb | RPC | Flags |
|---|---|---|
| `record add <zone>` | `AddRecord` | `--type`, `--name`, `--value`, `--ttl` (3600), plus the type's fields below |
| `record update <zone>` | `UpdateRecord` | as `add`; the record of that type and name is replaced |
| `record delete <zone>` | `DeleteRecord` | `--type`, `--name` |
| `record list <zone>` | `ListRecords` | `--type`, `--page`, `--page-size` |
| `record get <zone>` | `ListRecords` | `--type`, `--name` |

| Flag | Verb | Type | Default |
|---|---|---|---|
| `--type` | all | string | none; required except on `list` |
| `--name` | `add`, `update`, `delete`, `get` | string | none; required |
| `--value` | `add`, `update` | string | empty |
| `--ttl` | `add`, `update` | uint32, seconds | 3600 |
| `--priority`, `--weight`, `--port` | `add`, `update` | uint32 | 0 |
| `--flags` | `add`, `update` | uint32 | 0 |
| `--tag` | `add`, `update` | string: `issue`, `issuewild`, `iodef` | empty |
| `--usage`, `--selector`, `--matching-type` | `add`, `update` | uint32 | 0 |
| `--page`, `--page-size` | `list` | uint32 | 0 |

`--type` is case-insensitive. The writable types and the fields each one
takes:

| Type | `--value` holds | Extra flags |
|---|---|---|
| A, AAAA | address | — |
| CNAME, NS | target name | — |
| TXT | text | — |
| MX | exchange | `--priority` |
| SRV | target | `--priority`, `--weight`, `--port` |
| CAA | value | `--flags`, `--tag` |
| TLSA | certificate data (hex) | `--usage`, `--selector`, `--matching-type` |

No record verb writes an SOA, DNSKEY, DS, RRSIG or NSEC-family record: the SOA
is set at zone creation, and `dnssec sign` makes the rest. Writing one returns `ErrRecordTypeNotWritable`.
`record list` does not show them either: with one of these types in `--type` it
returns an empty list. Ask the DNS server itself (`dig`) to see them.

The proto has no single-record read, so `record get` lists the zone's records
of `--type` and keeps the ones whose stored name is exactly `--name`. If none match, it returns
`ErrRecordNotFound`.

```sh
platformctl dns record add example.test. --type a --name www --value 192.0.2.10
platformctl dns record add example.test. --type srv --name _sip._tcp \
    --value sip.example.test. --priority 10 --weight 5 --port 5060
platformctl dns record update example.test. --type a --name www --value 192.0.2.11
platformctl dns record list example.test. --type a
platformctl dns record get example.test. --type a --name www -o yaml
platformctl dns record delete example.test. --type a --name www
```

---

## DNSSEC, resolution and registration

| Verb | RPC | Output |
|---|---|---|
| `dnssec sign <zone>` | `SignZone` | the signed zone |
| `dnssec status <zone>` | `GetDNSSECStatus` | zone, enabled, signed, algorithm, key size, key count, one `ds` row per DS (`keytag alg digest-type digest`) |
| `resolve <fqdn> [--type]` | `Resolve` | matching records. Without `--type`, every type is returned |
| `register <fqdn> <ip>` | `Register` | the zone the address was registered in |

`resolve --type` is a string, empty by default. The other three verbs have no
flags of their own.

```sh
platformctl dns dnssec sign example.test.
platformctl dns dnssec status example.test.
platformctl dns resolve www.example.test. --type a
platformctl dns register host.example.test 192.0.2.20
```

`dnssec status` is where the parent-zone DS records come from
([DNSSEC signing](engineering.md#dnssec-signing)).

---

## Transport coverage

The CLI never chooses a transport per verb. A verb fails on a transport that
does not carry its RPC, and the transport returns the error ([api.md](api.md) §2):

| Verb | Not carried by |
|---|---|
| `zone get`, `record update`, `dnssec sign`, `dnssec status`, `register` | QUIC (the SDK QUIC adapter maps only add, delete and list record, resolve, and zone create, update, delete and list: `grpcMethodToOpcodeMap` in `sdk/go/transport/quic/adapter.go`) |

Every other verb works on all transports. REST carries every verb.

---

## Errors

Flag and argument errors come back as typed errors before any RPC is sent:
`ErrUnknownRecordType`, `ErrRecordTypeNotWritable`, `ErrFlagRequired`. A failed
RPC is wrapped in `WrappedError`, whose message names what failed. A
failure to encode the `-o json|yaml` output is `ErrRenderFailed`.

---

## Adjacent CLI that touches DNS

- **ACME DNS-01 challenges**: `platformctl acme renew --challenge dns-01`
  requests a certificate with a DNS challenge ([ca/acme.md](../ca/acme.md)); see
  [ACME dns-01 challenges](engineering.md#acme-dns-01-challenges).
- **DANE**: TLSA records are published with `record add --type tlsa` or by the
  platform itself; see [DANE and TLSA records](engineering.md#dane-and-tlsa-records).

---

## Integration parity

The CLI leg of `test/integration/dns/` runs the same assertions as the gRPC leg.
Its adapter (`cli_adapter.go`) carries every `DNSService` RPC over these verbs
with `-o json` and decodes the protojson output.
