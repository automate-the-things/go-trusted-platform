# CA Configuration

> **Status: REFERENCE** · Last verified: 2026-10-13
> The `certificate-authority:` configuration block (`trustedca.CAConfig`, re-exported from the stack).

This document provides the complete configuration reference for the
Certificate Authority component.

## Configuration File

The CA configuration is part of the main platform configuration file:

```yaml
# /etc/trusted-platform/config.yaml

certificate-authority:
  # Index of the issuing CA in the identity array: 1 = the intermediate
  # (see "Issuing CA and path lengths" below)
  selected-ca: 1

  # Upstream field; platformd does NOT forward it (see note below)
  default-validity-days: 365

  # Add localhost and this host's non-loopback IPv4 addresses to the TLS
  # certificates that platformd requests for its web services (development)
  include-localhost-sans: true

  # Refuse a software-backed CA key with an empty password. Read but not yet
  # enforced: platformd does not pass it to the SDK CA.
  require-key-password: true

  # Upstream field; platformd IGNORES it (see note below)
  home-dir: /var/lib/trusted-platform/ca

  # CA hierarchy defined as array of identity configurations
  identity:
    - # Root Certificate Authority (index 0)
      keystore-type: software       # software, tpm2, pkcs11
      keystores:
        software:
          platform-policy: true
        tpm2:
          srk-handle: 0x81000001
          srk-auth: "kms://ca/root/tpm2/srk-auth?ensure=true&len=32&enc=raw"
          platform-policy: true
      keys:
        - algorithm: RSA
          rsa:
            size: 2048
          signature-algorithm: SHA256-RSA
          hash: SHA-256
          store: software
          password: "kms://ca/root/keys/0/password?ensure=true&len=32&enc=base64"
          platform-policy: true
      valid: 50                     # Validity in years
      max-path-length: 1            # One CA, the intermediate, may follow the root
      subject:
        cn: root-ca.example.com
        organization: Example Corp
        country: US
        province: State
        locality: City
        address: 123 Example Street
        postal-code: "12345"
      sans:
        dns:
          - root-ca.example.com
        email:
          - admin@example.com

    - # Intermediate Certificate Authority (index 1)
      keystore-type: software
      keystores:
        software:
          platform-policy: true
        tpm2:
          srk-handle: 0x81000001
          srk-auth: "kms://ca/issuing/tpm2/srk-auth?ensure=true&len=32&enc=raw"
          platform-policy: true
      keys:
        - algorithm: RSA
          rsa:
            size: 2048
          signature-algorithm: SHA256-RSA
          hash: SHA-256
          store: software
          password: "kms://ca/issuing/keys/0/password?ensure=true&len=32&enc=base64"
          platform-policy: true
      valid: 10
      max-path-length-zero: true
      subject:
        cn: ca01.example.com
        organization: Example Corp
        country: US
        province: State
        locality: City
        address: 123 Example Street
        postal-code: "12345"
      sans:
        dns:
          - ca01.example.com
          - ca.example.com
        email:
          - admin@example.com
```

### Issuing CA and path lengths

`selected-ca` is the index in `identity` of the CA that issues the platform's
certificates. The hierarchy has two levels: the root signs the intermediate, and
the intermediate signs every leaf.

| `selected-ca` | Identities | Issuer |
|---------------|------------|--------|
| `1` | root and intermediate | The intermediate. Every shipped configuration sets this |
| `0` or absent | root and intermediate | The intermediate: the root never issues leaves |
| `0` or absent | root only | The root, because there is no other CA |
| anything else | any | Refused at start: the index names no CA platformd builds |

The path length constraint (RFC 5280 §4.2.1.9) is the number of CA certificates
that may follow a CA in a chain. The shipped configurations set it on both CAs:

- root: `max-path-length: 1`, so only the intermediate may follow it;
- intermediate: `max-path-length-zero: true`, which writes `pathlen:0`. A chain
  with a further CA beneath the intermediate fails verification.
  `max-path-length: 0` alone means "no constraint", so the zero needs its own key.

The constraints are written when a CA certificate is created. Changing the keys
does not change a CA certificate that already exists.

Two fields of the upstream `CAConfig` schema have no effect in platformd today:

- `default-validity-days` is decoded but not forwarded. `App.LoadCA`
  and `App.InitCA` (`pkg/app/app.go`) build
  `quicbaasca.Params` from `Identity` and the three store factories only
  (`App.caParams`), so
  `quicbaasca.NewCA` never sees the value and the CA keeps its built-in
  365-day default whatever is configured.

- `home-dir` is ignored. `App.InitCA` overwrites it with `platform-dir`, and
  both `InitCA` and `LoadCA` build the CA stores with `NewCAStoreFactory`
  (`pkg/app/ca_factory.go`). Do not point backup tooling at `home-dir`.

### Backing up CA state

CA state is split between `platform-dir` and the QuicBaaS data directory.
Back up both, because neither one alone can restore the CA:

| CA data | Stored through | Default location (embedded QuicBaaS) |
|---------|----------------|--------------------------------------|
| Certificates (`x509` partition), CRLs and revocation records | SDK ObjectStorage (`CreateCertStore`, `CreateObjectStore`, `pkg/app/ca_factory.go`). Here `<platform-dir>/ca/<issuing CN>` is only a key prefix inside the SDK | The `default` local object backend at `<quicbaas.data-dir>/objectstorage/` (`pkg/storage/quicbaas/config.go`, `ToQuicBaaSConfig`) |
| CA signing keys (software keystore) | The go-xkms `software` backend. `App.initStores` registers it, on file storage, before QuicBaaS starts (`pkg/app/app.go`). `ServiceInitialize` runs only once, so the embedded QuicBaaS KMS and `App.initXKMSService` reuse that backend | **`<platform-dir>/ca/<issuing CN>/`** on the platformd host. The issuing CN is `identity[selected-ca]`, or `identity[1]` when `selected-ca` is 0 and more than one identity is configured |

`quicbaas.data-dir` is configured on its own, separately from
`platform-dir` (default `trusted-data/quicbaas`, `pkg/app/app.go`). To back
up a CA:

1. Stop platformd, or take the backup from a consistent snapshot of the
   file system, so object storage, the key store and the KV store agree.
2. Back up the software keystore directory `<platform-dir>/ca/<issuing CN>/`.
   It holds the CA private keys. Without it, the certificates in `data-dir`
   cannot sign anything.
3. Back up the whole `quicbaas.data-dir` and, when it is set outside it,
   `quicbaas.wal-dir`. Back up the directory as a unit: the CA keystore
   reads its certificates from the object store (`CreateKeyStore`).
4. If a CA key uses a hardware or cloud KMS backend (TPM 2.0, PKCS#11, cloud
   KMS) instead of software, that private key is in neither directory. Back
   it up with that backend's own tools.
5. A remote transport (`quicbaas.transport` other than `embedded`) keeps the
   object store and the KMS operations on the QuicBaaS server. In that case,
   back up that server's data directory and KMS backend as well as
   `<platform-dir>/ca/<issuing CN>/` on the platformd host.

## Identity Configuration

Each CA in the hierarchy is configured as an entry in the `identity` array.
Every identity needs `subject.cn`, a `valid` above 0 (in years) and at least one
entry in `keys`. The shipped platform files also set `is-root: true` on the
root, identity 0.

### Subject Configuration

| Field        | Type   | Description                      | Required |
|--------------|--------|----------------------------------|----------|
| cn           | string | Common Name                      | Yes      |
| organization | string | Organization (O)                 | No       |
| organizational-unit | string | Organizational Unit (OU)  | No       |
| country      | string | Country (C) - 2-letter code      | No       |
| province     | string | State/Province (ST)              | No       |
| locality     | string | Locality/City (L)                | No       |
| address      | string | Street Address                   | No       |
| postal-code  | string | Postal Code                      | No       |

### Subject Alternative Names

`sans` takes `dns`, `ips`, `email` and `uris` (string lists) and
`hardware-module` (the RFC 4108 hardware module name for TPM/HSM device
identities). `hardware-module` is decoded, but it is not written into the CA
certificate.

### Key Configuration

Each CA identity takes a list of keys, and at least one is required. The first
key is the CA key: the CA certificate holds it, and the CA signs with it. For
the root, platformd also generates the other keys, one per algorithm. For the
intermediate it ignores them.

An RSA key has 2048 or 4096 bits, and an ECDSA key uses P-256 or P-384. A `size`
below 4096 gives a 2048-bit key, and `P-521` gives a P-384 key.

```yaml
identity:
  - # CA Identity Configuration
    keystore-type: software         # Default keystore: software, tpm2, pkcs11

    # Configure available keystores
    keystores:
      software:
        platform-policy: true       # Use platform security policy
        password: "kms://ca/root/software/password"  # fallback for keys with no password

      tpm2:
        srk-handle: 0x81000001      # Storage Root Key handle
        srk-auth: "kms://ca/root/tpm2/srk-auth?ensure=true&len=32&enc=raw"  # SRK authorization value
        platform-policy: true

      pkcs11:
        module: /usr/lib/softhsm/libsofthsm2.so
        slot: 0
        pin: "kms://ca/root/pkcs11/pin"  # set when the token was initialised

    # Define keys for this CA (supports multiple algorithms/stores)
    keys:
      # PKCS#8 RSA, PKCS#1 v1.5 signatures (use SHA256-RSA-PSS for PSS padding)
      - algorithm: RSA
        rsa:
          size: 2048
        signature-algorithm: SHA256-RSA
        hash: SHA-256
        store: software             # software, tpm2, pkcs11
        password: "kms://ca/root/keys/0/password?ensure=true&len=32&enc=base64"
        platform-policy: true
        debug: true

      # TPM 2.0 RSA
      - algorithm: RSA
        rsa:
          size: 2048
        signature-algorithm: SHA256-RSA
        hash: SHA-256
        store: tpm2
        password: "kms://ca/root/keys/1/password?ensure=true&len=32&enc=base64"
        platform-policy: true

      # PKCS#8 ECDSA
      - algorithm: ECDSA
        ecc:
          curve: P-256              # P-256 or P-384
        signature-algorithm: ECDSA-SHA256
        hash: SHA-256
        store: software
        password: "kms://ca/root/keys/2/password?ensure=true&len=32&enc=base64"
        platform-policy: true

      # TPM 2.0 ECDSA
      - algorithm: ECDSA
        ecc:
          curve: P-256
        signature-algorithm: ECDSA-SHA256
        hash: SHA-256
        store: tpm2
        password: "kms://ca/root/keys/3/password?ensure=true&len=32&enc=base64"
        platform-policy: true

      # PKCS#8 Ed25519
      - algorithm: Ed25519
        signature-algorithm: Ed25519
        hash: SHA-256
        store: software
        password: "kms://ca/root/keys/4/password?ensure=true&len=32&enc=base64"
        platform-policy: true

    valid: 50                       # Certificate validity in years
    subject:
      cn: root-ca.example.com
      organization: Example Corp
      country: US
      province: State
      locality: City
      address: 123 Example Street
      postal-code: "12345"
    sans:
      dns:
        - root-ca.example.com
      email:
        - admin@example.com
```

## Intermediate CA Configuration

Intermediate CAs are additional entries in the `identity` array after the root CA:

```yaml
certificate-authority:
  selected-ca: 1                    # Use index 1 (first intermediate) for issuing
  identity:
    - # Root CA (index 0) - see above

    - # Intermediate CA (index 1)
      keystore-type: software
      keystores:
        software:
          platform-policy: true
        tpm2:
          srk-handle: 0x81000001
          srk-auth: "kms://ca/issuing/tpm2/srk-auth?ensure=true&len=32&enc=raw"
          platform-policy: true
      keys:
        - algorithm: RSA
          rsa:
            size: 2048
          signature-algorithm: SHA256-RSA
          hash: SHA-256
          store: software
          password: "kms://ca/issuing/keys/0/password?ensure=true&len=32&enc=base64"
          platform-policy: true
        - algorithm: ECDSA
          ecc:
            curve: P-256
          signature-algorithm: ECDSA-SHA256
          hash: SHA-256
          store: tpm2
          password: "kms://ca/issuing/keys/1/password?ensure=true&len=32&enc=base64"
          platform-policy: true
      valid: 10
      max-path-length-zero: true
      subject:
        cn: ca01.example.com
        organization: Example Corp
        country: US
        province: State
        locality: City
        address: 123 Example Street
        postal-code: "12345"
      sans:
        dns:
          - ca01.example.com
          - ca.example.com
        email:
          - admin@example.com
```

## ACME Server Configuration

ACME is configured per webservice in the `webservices` array:

```yaml
webservices:
  - name: public
    home: /var/lib/trusted-platform/public_html
    port: 8080
    tls-port: 8443
    index: index.html

    acme:
      enabled: true
      directory: https://server.example.com/api/v1/acme/directory
      terms-of-service: /tos.html
      challenges:
        - enroll-01           # TPM attestation for IDevID
        - dns-01              # DNS TXT record validation
        - endorse-01          # EK certificate for a TPM that has none
        - http-01             # Standard HTTP validation

    jwt:
      expiration: 60      # Token expiration in minutes (1 hour default)
      issuer: trusted-platform

    webauthn:
      display-name: Trusted Platform
      id: localhost
      origins:
        - https://server.example.com
        - https://localhost
        - http://localhost:8080

    cors:
      allowed-origins:
        - https://server.example.com
        - https://localhost
      allowed-methods:
        - GET
        - POST
        - PUT
        - DELETE
        - OPTIONS
      allowed-headers:
        - "*"
      allow-credentials: true

    # TLS key configuration
    key:
      algorithm: ECDSA
      ecc:
        curve: P-256
      signature-algorithm: ECDSA-SHA256
      hash: SHA-256
      store: software
      password: "kms://webservices/0/key/password?ensure=true&len=32&enc=raw"
      platform-policy: true

    # TLS certificate configuration
    certificate:
      acme:
        challenge: http-01    # Challenge type for an external ACME server
        renew: 15             # Decoded, but not used
      subject:
        cn: server.example.com
        organization: Example Corp
        country: US
        province: State
        locality: City
        address: 123 Example Street
        postal-code: "12345"
      sans:
        dns:
          - server.example.com
          - www.server.example.com
        email:
          - admin@example.com
```

`challenges` takes `http-01`, `dns-01`, `enroll-01`, `endorse-01` and
`device-attest-01`. platformd refuses to start when the list holds any other
name, or `device-attest-01` in a build that has no verifier for it.

By default the local CA issues the TLS certificate of a webservice. platformd
requests it from an external ACME server only when all three are true:

- `certificate.acme.challenge` is set.
- The top-level `acme.client.directory` names the ACME server.
- The webservice does not run the ACME server itself (`acme.enabled` is not
  true). In the example above it does, so the local CA issues the certificate.

platformd renews a webservice certificate when 30 days or less remain. No key
changes that limit.

## EK Trust Anchors and the AK Root

> **Status: NOT YET IN EFFECT.** Neither part below can be configured with the
> pinned modules. go-xkms v0.17.0-alpha has no `TCGConfig`, and the
> `trustedca.CAConfig` of go-quicbaas v0.12.0-alpha has no EK trust-anchor
> field. Both parts arrive with the go-quicbaas release that exposes go-xkms
> `TCGConfig` through its CA builder. That release follows the move to
> go-xkms v0.49.1-alpha. This section records the anchor policy that
> the configuration must follow.

### EK certificate trust anchors

From go-xkms v0.49.1-alpha on, the CA refuses every IAK and IDevID request when
its EK-certificate trust-anchor set (`TCGConfig.TrustAnchors`) is empty. It does
not fall back to a default set. The `certificate-authority` block passes the set
to go-xkms through the go-quicbaas CA builder. The set contains:

| Anchor | Why it is trusted |
|--------|-------------------|
| TPM manufacturer roots | They sign the EK certificates of discrete and firmware TPMs. |
| TPM endorsement intermediate | It issues the EK certificates that the platform creates. A platform-issued EK certificate is an EK credential whose issuer is not the TPM manufacturer (TCG EK Credential Profile 2.7 §2.2). |
| Platform intermediate (interim) | It is recorded as the platform EK anchor until the endorsement intermediate is the default EK issuer, and is then removed. |

The platform root is never an anchor. An EK certificate signed directly by the
root is refused, as is one that chains to any CA outside the set.

The platform issues EK certificates only through the `endorse-01` ACME
challenge and the platform provisioning paths. Each issuance follows a
residency challenge.

Provisioning follows TCG *TPM 2.0 Keys for Device Identity and Attestation*
v1.10 §6.1.2:

1. The EK certificate is verified against the anchor set (step 5b) before
   MakeCredential.
2. The IAK or IDevID certificate is issued only after ActivateCredential returns
   the nonce (steps 6-9).

### The `ak-root` endorsement

The attestation verifier is seeded with an `ak-root` endorsement that names the
platform's AK issuer. The seed is set in production code and replaces the
test-only `reference-signer`. Without an `ak-root`, the verifier cannot check
AKs and refuses admission. The verifier accepts only AK certificates from that
issuer. TPM residency is verified before the verifier relies on any certificate
that carries TCG OIDs (TPM 2.0 Keys for Device Identity and Attestation 1.1 §4).

## Revocation and Extensions

There is no `revocation:`, `policy:` or `ca.database` block. Revocation
pointers and the path length are set per identity. The URLs of an identity go
into the certificates that this CA issues and into its own CA certificate:

| Key | Type | Meaning |
|-----|------|---------|
| `crl-distribution-points` | list | CRL URLs written into issued certificates |
| `crl-validity-days` | int | Validity of a generated CRL (default 7) |
| `ocsp-servers` | list | OCSP responder URLs written into issued certificates (AIA) |
| `issuing-certificate-urls` | list | Issuer certificate URLs (AIA) |
| `policy-identifiers` | list | Certificate policy OIDs. Decoded, but not written into any certificate today |
| `max-path-length` | int | Number of CAs allowed below this one: 1 on the root ([above](#issuing-ca-and-path-lengths)). When it is 0 or absent, the certificate has no path length limit, unless `max-path-length-zero` is set |
| `max-path-length-zero` | bool | Writes a path length limit of 0, as on the intermediate |
| `parent-ca` | string | Decoded, but not used: platformd always signs identity 1 with identity 0 |

Certificates and revocation records are kept in the platform certificate store,
not a database ([architecture.md](architecture.md) §Persistence).

## Secrets

platformd does not expand environment variables in `config.yaml`. Passwords,
PINs and SRK authorization values are `kms://` references resolved through the
platform KMS (`?ensure=true` generates the value on first use).

## Example Configurations

### Minimal Development Configuration

```yaml
certificate-authority:
  selected-ca: 1
  default-validity-days: 365
  require-key-password: true

  identity:
    - # Root CA
      max-path-length: 1            # one CA (the intermediate) below it
      keystore-type: software
      keystores:
        software:
          platform-policy: true
      keys:
        - algorithm: ECDSA
          ecc:
            curve: P-256
          signature-algorithm: ECDSA-SHA256
          hash: SHA-256
          store: software
          password: "kms://ca/root/keys/0/password?ensure=true&len=32&enc=base64"
          platform-policy: true
      valid: 5
      subject:
        cn: dev-root-ca.local
        organization: Development
        country: US
      sans:
        dns:
          - dev-root-ca.local

    - # Intermediate CA
      max-path-length-zero: true    # path length 0: issues leaves only
      keystore-type: software
      keystores:
        software:
          platform-policy: true
      keys:
        - algorithm: ECDSA
          ecc:
            curve: P-256
          signature-algorithm: ECDSA-SHA256
          hash: SHA-256
          store: software
          password: "kms://ca/issuing/keys/0/password?ensure=true&len=32&enc=base64"
          platform-policy: true
      valid: 2
      subject:
        cn: dev-ca.local
        organization: Development
        country: US
      sans:
        dns:
          - dev-ca.local
```

Every shipped platform file sets these path lengths: the root allows one CA
below it, and the intermediate, with `max-path-length-zero: true` (go-xkms
writes a zero limit only with that flag), allows none. The issuing CA is
`selected-ca`; the old key `platform-ca` was never read, and a file that
still carries it is refused by name. Key case is ignored, so a file that
spells the `certificate-authority` section in more than one letter case is
refused too: only one of the spellings would be read. platformd's `--intermediate` flag
overrides `selected-ca` only when it is above 0 (its default 0 uses the
file). The CA is built from identity 0, the root, and identity 1, its
intermediate, so an index above 1, or one outside the configured identities,
is refused at startup before the datastores open. A `certificate-authority`
section with no identities has no usable index and is refused the same way;
only a file without the section starts without this check.

### Production TPM Configuration

```yaml
certificate-authority:
  selected-ca: 1
  default-validity-days: 365
  require-key-password: true

  identity:
    - # Root CA with TPM-backed keys
      max-path-length: 1            # one CA (the intermediate) below it
      keystore-type: tpm2
      keystores:
        tpm2:
          srk-handle: 0x81000001
          srk-auth: "kms://ca/tpm2/srk-auth?ensure=true&len=32&enc=raw"
          platform-policy: true
      keys:
        - algorithm: RSA
          rsa:
            size: 4096
          signature-algorithm: SHA384-RSA
          hash: SHA-384
          store: tpm2
          password: "kms://ca/keys/0/password?ensure=true&len=32&enc=base64"
          platform-policy: true
        - algorithm: ECDSA
          ecc:
            curve: P-384
          signature-algorithm: ECDSA-SHA384
          hash: SHA-384
          store: tpm2
          password: "kms://ca/keys/1/password?ensure=true&len=32&enc=base64"
          platform-policy: true
      valid: 20
      subject:
        cn: root-ca.enterprise.com
        organization: Enterprise Corp
        country: US
        province: California
        locality: San Francisco
      sans:
        dns:
          - root-ca.enterprise.com
        email:
          - security@enterprise.com

    - # Intermediate CA
      max-path-length-zero: true    # path length 0: issues leaves only
      keystore-type: tpm2
      keystores:
        tpm2:
          srk-handle: 0x81000001
          srk-auth: "kms://ca/tpm2/srk-auth?ensure=true&len=32&enc=raw"
          platform-policy: true
      keys:
        - algorithm: RSA
          rsa:
            size: 4096
          signature-algorithm: SHA256-RSA
          hash: SHA-256
          store: tpm2
          password: "kms://ca/keys/2/password?ensure=true&len=32&enc=base64"
          platform-policy: true
      valid: 10
      subject:
        cn: ca.enterprise.com
        organization: Enterprise Corp
        country: US
        province: California
        locality: San Francisco
      sans:
        dns:
          - ca.enterprise.com
          - issuing-ca.enterprise.com
        email:
          - security@enterprise.com
```

## Configuration Validation

There is no `platformctl ca validate-config` and `ca init` has no `--dry-run`.
`platformctl ca init` asks platformd to initialize the CA from the
configuration that platformd loaded. When a CA exists already, the command
reports it and changes nothing, and `--force` is refused; see
[cli.md](cli.md#ca-init).

## Related Documentation

- [Architecture](architecture.md) - CA design
- [ACME](acme.md) - ACME server configuration
- [API Reference](api.md) - API documentation
- [CLI Usage](cli.md) - Command-line reference
