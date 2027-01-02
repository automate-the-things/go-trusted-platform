# Certificate Authority — CLI

> **Status: NORMATIVE** · Scope: `platformctl ca`, `platformctl acme` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The code is `pkg/cli/commands/ca/` and `pkg/cli/commands/acme/`.

---

## 1. Two command groups

```
platformctl ca      Certificate Authority operations
platformctl acme    ACME certificate management
```

### Global flags

`platformctl` persistent flags (`pkg/cli/commands/root.go`), precedence
**flag > environment > config file > default**:

| Flag | Short | Default | Environment |
|---|---|---|---|
| `--config` | `-c` | platform default | `PLATFORMCTL_CONFIG` |
| `--context` | | the config's `current_context` | `PLATFORMCTL_CONTEXT` |
| `--transport` | | from context | `PLATFORMCTL_TRANSPORT` |
| `--server` | | from context | `PLATFORMCTL_SERVER` |
| `--server-name` | | | `PLATFORMCTL_SERVER_NAME` |
| `--output` | `-o` | `table` | `PLATFORMCTL_OUTPUT` |
| `--verbose` | `-v` | `false` | |
| `--no-color` | | `false` | `NO_COLOR` |

`ca bundle` rebinds `-o` to `--output` as a **file path**, and `ca crl export`
rebinds `--output` the same way. Use long forms.

---

## 2. `platformctl ca`

| Verb | Positional | Purpose |
|---|---|---|
| `init` | — | Initialise the Certificate Authority |
| `info` | — | CA information |
| `issue` | `[cn] [store] [algorithm]` | Issue a certificate for a newly generated key |
| `sign-csr` | `[csr-file]` | Certify the key that signed a CSR |
| `certificate` | `[serial]` | Retrieve a certificate by serial |
| `list` | — | List issued certificates |
| `renew` | `<serial>` | Renew an existing certificate |
| `revoke` | `[serial]` | Revoke an issued certificate |
| `verify` | `[cert-path]` | Verify a certificate |
| `bundle` | — | Print or save the CA bundle (PEM) |
| `export-bundle` | — | The same command as `bundle`, under its other name |
| `crl` | — | Show the CRL; `crl export` writes it to a file |
| `install-ca-certificates` | — | Install CA certificates into the system trust store |
| `uninstall-ca-certificates` | — | Remove them |

### `ca info`

Prints whether the CA is initialised, its common name, whether it is an
intermediate, the default key algorithm and validity, the root and intermediate
certificates, and the configured key stores.

### `ca init`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--force` | `-f` | bool | `false` | Ask for re-initialisation; refused when a CA exists |

Creates the root and intermediate CAs the platform configuration describes. The
CA serves requests at once; no restart is needed. On a node that already has a
CA the command changes nothing and reports the existing CA. **`--force` does
not replace a CA**: platformd refuses it with `re-initialising an existing CA
is not supported`.

The caller needs the `ca:create` permission, or root on the Unix socket.

```bash
platformctl ca init
```

### `ca issue`

Positional: `[cn] [store] [algorithm]`.

**`ca issue` always generates a new key** in `[store]` and certifies it. It
cannot certify a key that already exists — use `ca sign-csr` for that.

`[store]` is one of `pkcs8` / `software` (also the default when empty),
`tpm` / `tpm2`, `pkcs11`, `awskms`, `gcpkms`, `azurekv`, `vault`, `quantum`,
`frost`. **Any other name is rejected** with `unknown key store type`; it never
falls back to a software key. In particular `kms` is not a store name.

`[algorithm]` is case-insensitive: `RSA-2048`, `RSA-3072`, `RSA-4096`,
`ECDSA-P256` (or `EC-P256`), `ECDSA-P384` (or `EC-P384`), `ED25519`. Anything
else, bare `rsa` or `ecdsa` included, is refused with `invalid key algorithm`.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--key-size` | int | `0` | Accepted and ignored: the size comes from `[algorithm]` |
| `--valid-days` | int | `365` | Validity period in days |
| `--sans-dns` | string | | SAN DNS names, comma-separated |
| `--sans-ips` | string | | SAN IPs, comma-separated |
| `--sans-email` | string | | SAN emails, comma-separated |
| `--key-usage` | string | | Comma-separated: `digitalSignature`, `keyEncipherment`, … |
| `--ext-key-usage` | string | | Comma-separated: `serverAuth`, `clientAuth`, … |

Note the flag names here are `--sans-dns` / `--sans-ips` / `--sans-email` taking
**comma-separated strings**, while `acme renew` uses `--sans-dns` /
`--sans-ip` / `--sans-email` as **repeatable string arrays**. Singular `--sans-ip`
in one group, plural `--sans-ips` in the other, and different types. Check which
group you are in.

### `ca sign-csr [csr-file]`

Certifies an existing KMS key for **code signing** from a PEM PKCS#10 request
the KMS signed. No key is generated, and the private key never reaches the
CA — this is how a KMS- or HSM-held key gets its certificate, paired with
`platformctl kms key csr`.

The CA refuses the CSR unless:

- its subject is one common name and nothing else — no `O`, `OU` or other
  attribute, and no SANs;
- that common name is the ID of a key the platform KMS holds, and the CSR's
  public key is that key's.

The certificate's usages are fixed: key usage `digitalSignature`, extended key
usage `codeSigning` only. There are no usage flags.

**Only the platform admin may run it**: root on the platformd host (over the
Unix socket, or with `--transport embedded`, which hosts platformd inside
platformctl), or a caller whose platform token grants `ca:sign-csr`.
`certs:generate` does not grant it. See `api.md` §4.

The desktop application offers the same operation under the same rule
([docs/daemon/cli.md](../daemon/cli.md) §8).

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--valid-days` | int | `365` | Validity period in days |
| `--out` | string | | Write the certificate PEM here instead of stdout |

With `--output json|yaml` it prints the same result object as `ca issue`.

```bash
sudo platformctl kms key csr rpi/fleet --out fleet.csr
sudo platformctl ca sign-csr fleet.csr --out fleet.pem
```

### `ca certificate [serial]`

`ca certificate`, `ca renew` and `ca revoke` also accept a common name in place
of the serial number.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--pem` | bool | `false` | Display the certificate in PEM |
| `--der` | bool | `false` | Include the DER encoding |

```bash
platformctl ca certificate 0a1b2c3d --pem
```

### `ca renew <serial>`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--days` | int | `365` | Validity of the new certificate in days |
| `--force` | bool | `false` | **Leave the old certificate's SANs out of the new one** |

Renewal always renews: there is no near-expiry check, with or without
`--force`. It revokes the old certificate, gives its key new material under the
same key name, and issues the new certificate on that key. Without `--force`
the new certificate keeps the old SANs. With it the new certificate has none,
so do not pass it for a TLS server certificate.

```bash
platformctl ca renew 0a1b2c3d --days 90
```

### `ca revoke [serial]`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--reason` | string | `unspecified` | `unspecified`, `key-compromise`, `ca-compromise`, `affiliation-changed`, `superseded`, `cessation`, `hold`, `privilege-withdrawn`, `remove-from-crl`, `aa-compromise`; also the names of the API, such as `REVOCATION_REASON_KEY_COMPROMISE` |
| `--delete-keys` | bool | `false` | Delete the associated key pair |

**`--reason` is not recorded.** platformd accepts it from the CLI and shows it in
the reply, but the CRL entry does not carry it. To put a reason in the CRL,
revoke with `DELETE /api/v1/ca/certificates/{serial}` on the web service
([api.md](api.md) §2).

**`--delete-keys` is irreversible** and separate from revocation: revoking marks
the certificate, deleting removes the key.

### `ca verify [cert-path]`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--crl` | bool | `true` | Check the certificate against the CRL |
| `--expiry` | bool | `true` | Report expiry as a check of its own |

The chain to this CA is always checked, and an expired certificate fails that
check even with `--expiry=false`.

The command exits 0 when the check ran, also for an invalid certificate. A
script reads the result from `--output json`.

```bash
platformctl ca verify ./web-01.pem
platformctl ca verify ./web-01.pem --crl=false
```

### `ca list`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--status` | | string | `all` | `valid`, `revoked`, `expired`, `all` |
| `--issuer` | | string | | Filter by issuer common name |
| `--page` | `-p` | uint32 | `1` | Page number |
| `--page-size` | `-s` | uint32 | `50` | Certificates returned, at most 1000 |

The filters apply before paging, so the totals count the matching
certificates. The root comes first, then the intermediate, then the issued
certificates from the oldest start of validity. The status shows a revoked
certificate as revoked. A page past the last one is empty.

### `ca bundle`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--output` | `-o` | string | | Write the PEM bundle to this file instead of stdout |
| `--intermediates` | | bool | `true` | Include the intermediate certificates |

`--output` here is a file path and hides the global format flag, so no flag
selects JSON or YAML. With a file, the command prints the path and the number of
certificates.

### `ca crl`

| Command | Flag | Type | Default | Meaning |
|---|---|---|---|---|
| `ca crl` | `--entries` | bool | `false` | List each revoked certificate |
| `ca crl export` | `--output` | string | **required** | File the CRL is written to, in DER |

### `ca install-ca-certificates` / `ca uninstall-ca-certificates`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--include-intermediates` | bool | `true` | Handle the intermediate certificates as well as the root |

Both verbs need the `trust:write` permission and act on **the host platformd
runs on**, not the caller's.

Install writes the root to
`/usr/local/share/ca-certificates/trusted-platform-ca.crt` and each
intermediate to a file beside it (`trusted-platform-ca-intermediate-1.crt`).
Running it again changes nothing. It does not refresh the host's trust bundle,
so run `update-ca-certificates` on that host afterwards.

Uninstall removes only files this CA wrote, and reports when there is nothing to
remove. With `--include-intermediates=false` it leaves the intermediate files in
place, and it refuses an older file that holds the root and the intermediate
together.

To trust the CA on another host, write the bundle there yourself:

```bash
platformctl ca bundle | sudo tee /usr/local/share/ca-certificates/platform.crt
sudo update-ca-certificates
```

### Examples

```bash
platformctl ca info
platformctl ca issue web-01.example.com pkcs8 RSA-2048 --valid-days 90 \
    --sans-dns web-01.example.com,web.example.com --ext-key-usage serverAuth
platformctl ca list --page-size 200
platformctl ca revoke 0a1b2c3d
platformctl ca bundle --output ./ca-bundle.pem
platformctl ca crl --entries
platformctl ca crl export --output ./ca.crl
```

---

## 3. `platformctl acme`

| Verb | Positional | Purpose |
|---|---|---|
| `register` | — | Register a new ACME account |
| `renew` | — | Request or renew a certificate |
| `download` | `<certificate-url>` | Download a certificate from the ACME server |
| `rotate-key` | — | Rotate the ACME account key |

**No verb completes today.** platformd has no ACME call on any transport, and
the platform SDK client the CLI uses has no ACME entry, so each verb checks its
input and then refuses with `ErrACMEDaemonCallMissing`, naming the RFC 8555
operation the daemon call would carry. This is an SDK gap (go-quicbaas), not a
CLI defect: the CLI never talks to an ACME server itself. Invalid input is
always refused first, with its own error, so a typo is never reported as the
gap.

| Verb | Validates | Refuses with the gap for |
|---|---|---|
| `register` | `--email` is present and a bare address (`admin@example.com`, no display name, no `mailto:`) | RFC 8555 §7.3 newAccount |
| `renew` | `--authz` and `--challenge` are known types; `--authz ip` has at least one `--sans-ip`; a `--cn`, `--sans-dns` or `--sans-ip` names the identifier | RFC 8555 §7.4 order and finalize |
| `download` | `<certificate-url>` is an absolute `https://` URL with a host (RFC 8555 §6.1) | RFC 8555 §7.4.2 certificate download |
| `rotate-key` | — (no input) | RFC 8555 §7.3.5 key change |

The refusal reads `acme <verb>: platformd has no ACME call for RFC 8555 <section> (SDK gap)`.

### `acme register`

`--email` (string) is the only flag: the account contact. It is required.

### `acme renew`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--directory` | string | `https://localhost:8443/api/v1/acme/directory` | ACME server directory URL |
| `--ca-cert` | string | `ca-bundle.pem` | ACME server root certificate |
| `--email` | string | | Account email |
| `--authz` | string | `dns` | `dns`, `ip`, `permanent-identifier` |
| `--challenge` | string | `http-01` | `http-01`, `dns-01`, `endorse-01`, `device-01`, `device-attest-01` |
| `--cn` | string | | Subject common name |
| `--organization`, `--organizational-unit`, `--country`, `--province`, `--locality`, `--street-address`, `--postal-code` | string | | Subject fields |
| `--sans-dns`, `--sans-email`, `--sans-ip` | string array | | SANs, **repeatable** |

**`--challenge` is where device enrollment happens.** `endorse-01`,
`device-01` and `device-attest-01` are the TPM-based challenge types — they let
a device prove what it is rather than proving control of a name. `--authz
permanent-identifier` is the authorization type that pairs with them.
The stack's ACME server offers `enroll-01`, not `device-01`; the flag accepts
the latter and rejects the former. It does not offer `device-attest-01` yet
either ([acme.md](acme.md)).

**The `--directory` default points at a local development address.** In any real
deployment, pass the platform's ACME directory URL explicitly.

`acme download` and `acme rotate-key` take no flags.

```bash
platformctl acme register --email ops@example.com

platformctl acme renew --directory https://ca.example.com/api/v1/acme/directory \
    --cn web-01.example.com --challenge dns-01 \
    --sans-dns web-01.example.com --sans-dns web.example.com

platformctl acme rotate-key
```

---

## 4. What the CLI does not cover

| Capability | Reach it with |
|---|---|
| Get the bootstrap bundle, or the root or intermediate summary | REST `/api/v1/ca/bootstrap`, `/api/v1/ca/root`, `/api/v1/ca/intermediate` |
| Record a revocation reason in the CRL | REST `DELETE /api/v1/ca/certificates/{serial}` |

---

## Errors

The commands talk to `platformd` over the selected transport (`unix`, `grpc`,
`rest`, `quic`, `mcp` or `embedded`). See [daemon/cli.md](../daemon/cli.md) §2
for how to select a transport.

The typed errors are in `pkg/cli/commands/ca/errors.go`. Of note for
`ca bundle`:

| Type | Meaning |
|------|---------|
| `ErrDaemonConnectionRequired` | The CLI could not connect to `platformd`. Check `--server` or `--context` and that the daemon is running. |
| `ErrCANotInitialized` | The connection offers no CA service. |
| `ErrCABundleFailed` | The bundle could not be retrieved or written. The reason is in the message. |
| `ErrBundleEmpty` | The CA returned an empty bundle. |

---
