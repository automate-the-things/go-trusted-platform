# DNS Configuration Reference

> **Status: REFERENCE** · Last verified: 2026-12-27
> The `dns:` section of the platform configuration (`Config`, `pkg/dns/config.go`).

## Where it is read

The `dns:` section is part of the platform configuration file. platformd
reads exactly one file: the one `--config` names, or else the first
`config.yaml` it finds in this order (`initConfig`, `pkg/app/app.go`):

| Location | Description |
|----------|-------------|
| `etc/config/trusted-platform/config.yaml` | Relative to the working directory |
| `<platform-dir>/etc/config.yaml` | Platform home (`--platform-dir`) |
| `~/.trusted-platform/config.yaml` | User-specific configuration |
| `<config-dir>/config.yaml` | `--config-dir`, default `/etc/trusted-platform` |
| `./config.yaml` | Working directory |

Files are not merged: the first one found is the whole configuration. Only
when no `config.yaml` exists in any of these locations does platformd look
for `config.<env>.yaml` (`--env`, default `dev`) in the same locations.

`initConfig` decodes the file with `viper.Unmarshal`, so the key names below are
the structs' `mapstructure` tags. Where a `yaml` tag differs (SOA `min_ttl`, DS
`key_tag`, TLSA `matching_type`, RRSIG `type_covered`, `original_ttl` and
`key_tag`), the `mapstructure` name, spelled as here, is the one the file must
use.

No `dns.*` key is read from the environment: only the daemon listener keys
are ([docs/daemon/configuration.md](../daemon/configuration.md)).

## Top-level keys

| Key | Type | Default | Read by |
|-----|------|---------|---------|
| `allow-registration` | bool | `false` | Master switch for the `Register` operation (`Service.Register`, `pkg/dns/service.go`). When it is off, a device enrollment completes without a DNS record |
| `allow-external-registration` | bool | `false` | `Register` of a name under a public (IANA) TLD that is outside both configured server zones |
| `allow-internal-registration` | bool | `false` | `Register` of a name under any other TLD that is outside both configured server zones |
| `default-ttl` | int | `0` | TTL of every record and zone the service creates without one: `Register`, the network sub-zone records, `CreateZone`, and an `AddRecord` with TTL 0 (`Config.RecordTTL`, `pkg/dns/config.go`). `0` means 3600. `dns.Run` refuses a value outside 0 to 2147483647 (RFC 2181 §8) with `ErrInvalidTTL` |
| `private-ipv4`, `private-ipv6` | string | detected | `${PRIVATE_IPv4}` / `${PRIVATE_IPv6}`, and `private-ipv4` is the internal-zone A record each webservice registers (`Service.RegisterWebservice`). Empty means the host's detected address (`App.StartDNS`, `App.newDNSService`) |
| `public-ipv4`, `public-ipv6` | string | the platform `public-ipv4` / `public-ipv6` (see [daemon configuration](../daemon/configuration.md#public-addresses)); empty when neither is set | `${PUBLIC_IPv4}` / `${PUBLIC_IPv6}`; `public-ipv4` is also the public-zone A record each webservice registers |
| `zone-subdomains` | bool | `false` | One internal sub-zone per SDN network zone; see [user.md](user.md) |
| `quicbaas` | map | below | Zone storage |
| `public`, `internal` | map | below | The two listeners and their zones |
| `resolver` | map | below | The daemon's own resolver |
| `dnssec` | map | off | [Signing](#dnssec) |
| `dane` | map | off | [TLSA generation](#dane) |
| `transfer` | map | off | [AXFR](#zone-transfer) |
| `dns64` | map | off | [DNS64](#dns64) |
| `attestation` | map | off | [Parsed, not read](#attestation) |

Anything else under `dns:` is ignored. There is no `shard-id`, `partition`,
`ddns` or `scheduler` key.

## quicbaas

Zones are stored through go-quicbaas under the `dns/zones` partition. platformd
keeps them in the platform's own store, the one the top-level `quicbaas:`
section configures, and **does not read `dns.quicbaas`**. The section is used
only when the CoreDNS plugin runs without platformd and has to open a store
itself (`setup`, `pkg/dns/plugin.go`). Its keys are the `quicbaas.Config` struct
(`pkg/storage/quicbaas/config.go`). `DefaultConfig` (`pkg/dns/config.go`) sets:

```yaml
dns:
  quicbaas:
    storage-backend: pebble
    data-dir: trusted-data/quicbaas
    wal-dir: trusted-data/quicbaas/wal
    spiffe-trust-domain: example.internal
    node-id: 1
    cache-size: 67108864       # 64 MiB
    log-level: warn
    consistency-level: linearizable
```

The other keys (`transport`, `address`, `unix-socket`, `pool`, `raft-address`,
`raft-listen-address`, `join-addresses`, `deployment-id`,
`raft-tls-cert-file` / `-key-file` / `-ca-file`, `compression`, `sync-writes`,
`request-timeout`, `startup-timeout`, `self-service-registration`, `vector`,
`admin-factors`, `passkey-device`, `bootstrap-admin-csr-path`,
`bootstrap-admin-piv-cert-path`, `webauthn-attestation-roots-file`,
`webauthn-aaguid-allowlist-file`) belong to the same struct.

## Servers

`public` and `internal` have the same three keys. A server whose section is
absent is not started, and with neither section platformd runs no DNS server.
The values in the third column are those of `DefaultConfig`
(`pkg/dns/config.go`); platformd does not fill them in for a key the file leaves
out, so set all three. A public server without a `port` is not started.

| Key | Type | `DefaultConfig` value | Description |
|-----|------|-----------------------|-------------|
| `port` | int | `8053` public, `9053` internal | UDP/TCP listen port |
| `forwarders` | list | public `4.4.4.4`, `8.8.8.8`; internal `192.0.2.1`, `192.0.2.2`, `192.0.2.3` | Upstreams for names outside the server's zones |
| `zone` | map | `example.com.` / `example.internal.` | The server's zone, below |

The internal server answers internal zones. The public server does not answer
from them: it logs a security event ([Security controls](engineering.md#security-controls)) and passes the
query on to its forwarders. Resolution and
forwarding are in [resolution.md](resolution.md).

## Zones

A zone (`entities.Zone`) has `id`, `name`, `tenant_id`, `ttl`, `description`,
`internal`, optional per-zone `ksk` / `zsk` key configs, and `records`.
`records` holds one list per type: `a`, `aaaa`, `cname`, `mx`, `ns`, `srv`,
`txt`, `caa`, `tlsa`, `ds`, `key` (DNSKEY), `rrsig`, `nsec`, `nsec3`,
`nsec3param`, and a single `soa`. `created_at`, `updated_at` and
`pending_address_records` are kept by the platform; do not set them.

```yaml
dns:
  internal:
    port: 9053
    forwarders: ["192.0.2.1"]
    zone:
      name: example.internal.
      ttl: 3600
      internal: true
      records:
        soa:
          name: example.internal.
          mname: ns1.example.internal.
          rname: hostmaster.example.internal.
          serial: 1
          refresh: 86400
          retry: 7200
          expire: 86400
          min_ttl: 3600
          ttl: 3600
        ns:
          - {name: example.internal., value: ns1.example.internal., ttl: 3600}
        a:
          - {name: ns1, value: "${PRIVATE_IPv4}", ttl: 3600}
          - {name: "${HOSTNAME}", value: "${PRIVATE_IPv4}", ttl: 3600}
```

Every record has a `name` and a `ttl`. The other fields of the types you write
by hand:

| List | Fields |
|------|--------|
| `a`, `aaaa`, `cname`, `ns`, `txt` | `value` |
| `mx` | `priority`, `value` |
| `srv` | `priority`, `weight`, `port`, `target` |
| `caa` | `flags`, `tag`, `value` |
| `tlsa` | `usage`, `selector`, `matching_type`, `data` |
| `soa` | `mname`, `rname`, `serial`, `refresh`, `retry`, `expire`, `min_ttl` |

The DNSSEC types are in [Record types](engineering.md#record-types); owner names (`@`,
relative and fully qualified) are in [Owner names](engineering.md#owner-names). The
zone model is in [Zones](engineering.md#zones).

## Macros

At startup a configured zone that is not yet in the store is expanded (`Expand`,
`pkg/dns/macros.go`, called by `processZone`, `pkg/dns/plugin.go`) and saved. A
zone already in the store is not expanded again. If the local hostname cannot be read,
startup fails with `ErrHostnameLookup`. `${NAME}` is replaced in the name and
value of A, AAAA, CNAME, MX, NS and TXT records and in the name and target of
SRV records. SOA, CAA, TLSA and DNSSEC records are not expanded.

| Macro | Value |
|-------|-------|
| `${PRIVATE_IPv4}`, `${PRIVATE_IPv6}` | `dns.private-ipv4` / `-ipv6` |
| `${PUBLIC_IPv4}`, `${PUBLIC_IPv6}` | `dns.public-ipv4` / `-ipv6` |
| `${PREFERRED_IP}` | The host's preferred IPv4 address; empty on a host with no route |
| `${HOSTNAME}` | `os.Hostname()` |
| `${PUBLIC_DOMAIN}`, `${PRIVATE_DOMAIN}` | `dns.public.zone.name` / `dns.internal.zone.name` |
| `${PUBLIC_FQDN}`, `${PRIVATE_FQDN}` | `<hostname>.<zone name>` |

Macros are not environment variables: an unknown `${NAME}` expands to the
empty string. An address record whose public address macro is empty is held back
from the zone and restored once the address is configured.

## DNSSEC

The keys of `dnssec:`. [Configuration](engineering.md#configuration) has a
complete example.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Sign the platform's zones |
| `default-key` | map | ECDSA P-256 | The platform `KeyConfig` that sets the signing algorithm when neither `ksk.key` nor `zsk.key` is set |
| `ksk.key`, `zsk.key` | map | none | A `KeyConfig` that sets the algorithm. One algorithm signs both roles: `ksk.key` wins over `zsk.key`, and a zone's own `ksk` or `zsk` wins over both |
| `ksk.lifetime`, `zsk.lifetime` | string | none | Checked at startup, not acted on (below) |
| `ksk.ttl`, `zsk.ttl` | uint32 | `0` | **Parsed, no effect**: nothing reads them |
| `signature-expiry` | string | `30d` | How long a signature is valid. A value that does not parse means `30d` |
| `nsec-mode` | string | NSEC | `nsec3`, in lower case, selects NSEC3. Any other value means NSEC |
| `nsec3-iterations` | uint16 | `0` | Extra NSEC3 hash iterations |
| `nsec3-salt` | string | empty | NSEC3 salt in hexadecimal. With `nsec3`, signing fails on any other text |

Two rules from the code:

- With `enabled`, every zone save re-signs the zone.
- Under FIPS mode, `nsec-mode: nsec3` stops startup with
  `ErrFIPSNSEC3Unsupported` (`DNSSECConfig.Validate`, `pkg/dns/config.go`).

`ksk.lifetime` and `zsk.lifetime` are validated but not acted on: with
`enabled`, a lifetime that is not a positive duration (`365d`, `720h`) stops
startup with `ErrInvalidKeyLifetime`, and there is no automatic rollover
([DNSSEC key rollover](engineering.md#dnssec-key-rollover)).

## DANE

| Key | Type | Read by |
|-----|------|---------|
| `enabled` | bool | TLSA publication for webservice certificates (`publishDANETLSA`, `pkg/app/app.go`) and BMC certificates |
| `auto-generate` | bool | With `enabled`, TLSA records for webservice certificates and for certificates the ACME server issues |
| `default-port` | uint16 | Port label of the TLSA owner name (`_443._tcp`); 0 means 443 |
| `ttl` | uint32 | TTL of generated TLSA records. The ACME hook defaults 0 to 3600; the other paths publish it as set |
| `default-usage` | uint8 | TLSA usage (0 PKIX-TA, 1 PKIX-EE, 2 DANE-TA, 3 DANE-EE), read by the ACME hook only, where 0 means 3; the publisher always writes 2, and 3 for DANE-EE |
| `default-selector` | uint8 | 0 full certificate, 1 SPKI. The ACME hook writes 1 for 0 |
| `default-matching-type` | uint8 | 0 full, 1 SHA-256, 2 SHA-512. The ACME hook writes 1 for 0 |
| `publish-dane-ee` | bool | Also publish a DANE-EE record from the leaf (`pkg/bootstrap/dane_publisher.go`) |
| `rollover-ttl` | uint32 | TTL of a pre-published BMC rollover record; 0 means 2 × `ttl` |
| `key-reuse` | bool | **Parsed, no effect**: its only reader, `RolloverManager`, is not constructed by platformd |

The ACME hook (`NewTLSAGenerationHook`, `pkg/webservice/v1/registry.go`) always
hashes the public key with SHA-256, so leave `default-selector` and
`default-matching-type` at 1 when the ACME server is in use. See
[DANE and TLSA records](engineering.md#dane-and-tlsa-records).

## Zone transfer

```yaml
dns:
  transfer:
    enabled: true
    tsig-keys:
      - {name: secondary1., algorithm: hmac-sha256, secret: "<base64>"}
```

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Serve AXFR to TSIG-authenticated secondaries. Absent or disabled refuses every transfer |
| `tsig-keys[].name` | string | none | TSIG key name, read as a lower-case fully qualified name |
| `tsig-keys[].algorithm` | string | `hmac-sha256` | The only algorithm the key works with: `hmac-sha256`, `hmac-sha384` or `hmac-sha512`. Any other value ends the start |
| `tsig-keys[].secret` | string | none | Shared secret in base64 |

A key without a name or a secret is ignored. See [Zone transfer (AXFR)](engineering.md#zone-transfer-axfr).

## DNS64

| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | `false` | Synthesise AAAA answers (RFC 6147) |
| `prefix` | `64:ff9b::/96` | RFC 6052 prefix; must match the NAT64 translator's |
| `translate-all` | `false` | Synthesise even when the name has AAAA records |
| `allow-ipv4` | `false` | Synthesise for queries that arrive over IPv4 |
| `servers` | internal only | `internal`, `public`, or both |

See [user.md](user.md) for the NAT64 half.

## Resolver

The daemon's own resolver (`ResolverConfig`, `pkg/dns/resolver.go`):

```yaml
dns:
  resolver:
    servers:
      - {address: 127.0.0.1, port: 8053}
    fallback:                  # []string of host:port, unlike servers
      - "1.1.1.1:53"
      - "8.8.8.8:53"
    search-domains: []
    local-forwarder:
      enabled: false
      listen: 127.0.0.1:53
      cache-size: 1000
```

platformd sends its lookups to the first `servers` entry only (`NetResolver`). It
does not act on further `servers`, `fallback`, `search-domains` or
`local-forwarder`. The `resolver` section, when present, must have at least one
server with an address and a port from 1 to 65535, or the DNS server refuses to
start.

See [resolution.md](resolution.md).

## Attestation

`attestation:` is parsed into `Config.Attestation`, but no runtime code reads
it: the `pkg/dns/attestation` package is not wired into any route. Setting it
has no effect. Its keys are `enabled`, `required`, `max-age`,
`default-pcr-policy`, `fallback` and `pcr-policies`. Each entry of
`pcr-policies` has a `description` and a list `pcrs`, whose items have `index`,
`description`, `any` and `expected`.

## See Also

- [Zones](engineering.md#zones) · [Records](engineering.md#record-types) · [Resolution](resolution.md)
- [DNSSEC](engineering.md#dnssec-signing) · [DNSSEC rollover](engineering.md#dnssec-key-rollover) · [DANE](engineering.md#dane-and-tlsa-records)
- [Zone transfer](engineering.md#zone-transfer-axfr) · [Security](engineering.md#security-controls)
