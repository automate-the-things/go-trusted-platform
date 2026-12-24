# platformctl ca

> **Status: REFERENCE** · Last verified: 2026-12-23
> The `platformctl ca` command reference. The code is `pkg/cli/commands/ca/`.

Certificate Authority operations. The commands talk to `platformd` over the
selected transport (`unix`, `grpc`, `rest`, `quic`, `mcp` or `embedded`). See
[daemon/cli.md](../daemon/cli.md) §2 for the global flags and how to select a
transport, and [ca/cli.md](../ca/cli.md) for the CA rules behind each verb.

## Subcommands

| Command | Description |
|---------|-------------|
| `ca init` | Initialize the Certificate Authority. |
| `ca info` | Display CA configuration, key stores and the CA certificates. |
| `ca issue <cn> <store> <algorithm>` | Generate a key and issue its certificate. |
| `ca sign-csr <csr-file>` | Certify an existing KMS key for code signing from its CSR. |
| `ca certificate <serial>` | Retrieve one certificate by serial number. |
| `ca list` | List issued certificates. |
| `ca verify <cert-path>` | Verify a certificate file against the CA chain and the CRL. |
| `ca renew <serial>` | Renew a certificate. |
| `ca revoke <serial>` | Revoke a certificate. |
| `ca crl` | Display the Certificate Revocation List. |
| `ca crl export` | Write the CRL to a file. |
| `ca bundle` | Print or save the CA trust bundle (PEM). |
| `ca export-bundle` | The same command as `ca bundle`, with the same flags. |
| `ca install-ca-certificates` | Install the CA certificates into the trust store of the platformd host. |
| `ca uninstall-ca-certificates` | Remove them again. |

## ca init

| Flag | Short | Type | Default | Description |
|------|-------|------|---------|-------------|
| `--force` | `-f` | bool | `false` | Ask for re-initialization. platformd refuses it when a CA exists. |

On a node that already has a CA, `ca init` changes nothing and reports the
existing CA. With `--force` platformd answers `re-initialising an existing CA
is not supported`.

```bash
platformctl ca init
```

## ca info

No flags of its own. Prints the common name, the initialization state, the
default key algorithm and validity, the root certificate, the intermediate
certificates and the configured key stores.

```bash
platformctl ca info --output json
```

## ca issue

```
platformctl ca issue <cn> <store> <algorithm> [flags]
```

All three arguments are required. The command always generates a new key in
`<store>`; use `ca sign-csr` for a key that exists. `<algorithm>` is
case-insensitive: `RSA-2048`, `RSA-3072`, `RSA-4096`, `ECDSA-P256` (or
`EC-P256`), `ECDSA-P384` (or `EC-P384`), `Ed25519`. The store names are in
[ca/cli.md](../ca/cli.md) §2.

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--key-size` | int | `0` | Accepted and ignored. The size comes from `<algorithm>`. |
| `--valid-days` | int | `365` | Validity period in days. |
| `--sans-dns` | string | _(empty)_ | DNS names, comma-separated. |
| `--sans-ips` | string | _(empty)_ | IP addresses, comma-separated. |
| `--sans-email` | string | _(empty)_ | Email addresses, comma-separated. |
| `--key-usage` | string | _(empty)_ | Key usages, comma-separated, such as `digitalSignature,keyEncipherment`. |
| `--ext-key-usage` | string | _(empty)_ | Extended key usages, comma-separated, such as `serverAuth,clientAuth`. |

```bash
platformctl ca issue web-01.example.com pkcs8 ECDSA-P256 \
    --valid-days 90 --sans-dns web-01.example.com,web.example.com \
    --ext-key-usage serverAuth
```

## ca sign-csr

Certifies a key the platform KMS already holds. The CSR subject is only a
common name, equal to the KMS key ID, and the CSR carries that key's public key.
The certificate is for code signing only. The caller needs the `ca:sign-csr`
scope, which `ca:write` does not include.

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--valid-days` | int | `365` | Validity period in days. |
| `--out` | string | _(stdout)_ | File for the certificate PEM. |

```bash
platformctl kms key csr rpi/fleet --out fleet.csr
platformctl ca sign-csr fleet.csr --out fleet.pem
```

## ca certificate

Looks a certificate up by its hexadecimal serial number. There is no
common-name lookup.

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--pem` | bool | `false` | With table output, print only the PEM. With JSON or YAML, include it. |
| `--der` | bool | `false` | Include the DER encoding. |

```bash
platformctl ca certificate 0a1b2c3d --pem
```

## ca list

| Flag | Short | Type | Default | Description |
|------|-------|------|---------|-------------|
| `--status` | | string | `all` | `valid`, `revoked`, `expired` or `all`. |
| `--issuer` | | string | _(empty)_ | Issuer common name. |
| `--page` | `-p` | uint32 | `1` | Page number. |
| `--page-size` | `-s` | uint32 | `50` | Certificates to return, at most 1000. |

**Only `--page-size` has an effect.** platformd ignores `--status`, `--issuer`
and `--page`, and answers with the first page: the root, the intermediate and
the stored certificates.

```bash
platformctl ca list --page-size 200
```

## ca verify

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--crl` | bool | `true` | Check the certificate against the CRL. |
| `--expiry` | bool | `true` | Report expiry as a separate check. An expired certificate fails the chain check even with `--expiry=false`. |

The command exits 0 when the check ran, also for a certificate that is not
valid. A script must read the result from `--output json`.

```bash
platformctl ca verify ./web-01.pem --output json
platformctl ca verify ./web-01.pem --crl=false
```

## ca renew

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--days` | int | `365` | Validity of the new certificate in days. |
| `--force` | bool | `false` | Leave the SANs of the old certificate out of the new one. |

Renewal has no near-expiry check. It revokes the old certificate, generates new
key material under the same key name and issues the new certificate on it. Do
not pass `--force` for a TLS server certificate: the new one has no SANs.

```bash
platformctl ca renew 0a1b2c3d --days 90
```

## ca revoke

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--reason` | string | `unspecified` | `unspecified`, `key-compromise`, `ca-compromise`, `superseded`, `cessation` or `hold`. Shown in the reply, not recorded in the CRL. |
| `--delete-keys` | bool | `false` | Also delete the key pair. This cannot be undone. |

```bash
platformctl ca revoke 0a1b2c3d --reason superseded
```

## ca crl

| Command | Flag | Type | Default | Description |
|---------|------|------|---------|-------------|
| `ca crl` | `--entries` | bool | `false` | List every revoked certificate. |
| `ca crl export` | `--output` | string | _(required)_ | File for the CRL, in DER. There is no short form. |

```bash
platformctl ca crl --entries
platformctl ca crl export --output ./ca.crl
```

## ca bundle

| Flag | Short | Type | Default | Description |
|------|-------|------|---------|-------------|
| `--output` | `-o` | string | _(stdout)_ | File for the PEM bundle. |
| `--intermediates` | | bool | `true` | Include the intermediate certificates. |

With `--output` the command also prints a short summary and the certificate
count. Here `--output`/`-o` is a file path and hides the global format flag, so
JSON and YAML cannot be selected on `ca bundle`.

```bash
# Print the bundle
platformctl ca bundle

# Save the bundle
platformctl ca bundle --output ./platform-ca.pem

# Only the root certificate
platformctl ca bundle --intermediates=false --output root.pem
```

## ca install-ca-certificates and ca uninstall-ca-certificates

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--include-intermediates` | bool | `true` | Handle the intermediate certificates as well as the root. |

Both commands need the `trust:write` scope and act on the host platformd runs
on. The root is `/usr/local/share/ca-certificates/trusted-platform-ca.crt`; each
intermediate is a file beside it, such as
`trusted-platform-ca-intermediate-1.crt`. Neither command refreshes the system
bundle: run `update-ca-certificates` on that host afterwards. Uninstall removes
only the files this CA wrote.

```bash
platformctl ca install-ca-certificates
platformctl ca uninstall-ca-certificates --include-intermediates=false
```

## Errors

The typed errors are in `pkg/cli/commands/ca/errors.go`. Of note for
`ca bundle`:

| Type | Meaning |
|------|---------|
| `ErrDaemonConnectionRequired` | The CLI could not connect to `platformd`. Check `--server` or `--context` and that the daemon is running. |
| `ErrCANotInitialized` | The connection offers no CA service. |
| `ErrCABundleFailed` | The bundle could not be retrieved or written. The reason is in the message. |
| `ErrBundleEmpty` | The CA returned an empty bundle. |
