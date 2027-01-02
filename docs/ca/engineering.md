# Certificate Authority (re-export frontage) — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/ca/`, `pkg/acme/`, the CA transport layer · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md).

---

## 1. This repository does not implement a CA

That is the first thing to know, and the package tree says it plainly.
`pkg/ca/` holds two packages:

```
pkg/ca/
    issuance/          (store names, Sign CSR policy, renewal order)
        errors.go
        issuance.go
        renew.go
        issuancetest/  (test support)
    quicbaas/
        errors.go
        keystore_adapter.go
        kms_adapter.go
```

`pkg/acme/` contains one directory: `storage/quicbaas/`.

The CA and ACME implementation is go-xkms's `TrustedCA`, consumed through
`go-quicbaas/sdk/go`. This repository supplies **adapters, request rules and
transport frontage** and serves the result as the platform's CA surface.

| File | Role |
|---|---|
| `pkg/ca/quicbaas/keystore_adapter.go` | `QuicBaaSKeyStore`: the key store the CA signs through, over the stack's KMS and crypto clients |
| `pkg/ca/quicbaas/kms_adapter.go` | `QuicBaaSKMSAdapter`: the CA's KMS client interface (`trustedca.CAKMSClient`) over the stack's KMS client |
| `pkg/acme/storage/quicbaas/` | ACME storage over the stack |
| `pkg/store/certstore/adapter.go` | Certificate store |
| `pkg/store/object/objstore_adapter.go` | Object store |

`App.LoadCA` and `App.InitCA` build the CA. `CAStoreFactory`
(`pkg/app/ca_factory.go`) gives each CA identity its own key store
(`QuicBaaSKeyStore`), certificate store and object store.

### Sign CSR's checks

Sign CSR certifies a KMS key for code signing. Before `issuance.SignCSR` calls
the CA's `SignCSR`, it:

- parses the CSR and verifies its self-signature (`parseCSR`);
- refuses any subject attribute but the common name and any subject alternative
  name (`checkNamesOnlyTheKey`);
- requires the CSR's key to be the KMS key the common name names
  (`checkKMSKey`).

These are the only checks on a CSR in this repository. The KMS lookup belongs
here because the KMS key names are the platform's.

**Never add certificate logic here.** If something is missing, it is missing in
go-xkms or in the quicbaas SDK, and the fix belongs there.

## 2. Exported surface

There is no CA type exported from this repository. The surface is:

- **gRPC** `CAService` — 13 RPCs (`pkg/api/grpc/proto/ca.proto`). platformd
  serves the implementation in `pkg/api/daemon/ca_grpc_service.go` and
  `ca_grpc_lifecycle.go`.
- **REST** — `pkg/webservice/v1/rest/ca/` on the web service, `CAHandlers` in
  `pkg/api/rest/ca_handlers.go` on the daemon's REST listener, and the ACME
  router `pkg/webservice/v1/router/acme.go`.
- **QUIC** — nine opcodes, `0xA0`–`0xA8`, plus Sign CSR at `0xCD`/`0x07`.
- **MCP** — ten `ca_*` tools.
- **SDK** — `sdk/go/services/ca`.

Sign CSR's policy and its `ca:sign-csr` check live once, in
`pkg/ca/issuance` (`SignCSR`, `AuthorizeSignCSR`); every transport's handler
calls them rather than restating them. gRPC adds the one transport-specific
grant, root on the Unix socket (`grpc.AuthorizeSignCSR`).

## 3. ACME is a protocol server, not a management API

`pkg/webservice/v1/router/acme.go` (`ACMERouter.RegisterRoutes`) mounts the
RFC 8555 endpoints under `/acme`: directory, new-nonce, new-account, account,
new-order, orders, order, finalize, authz, challenge, cert, revoke-cert and
key-change, plus a `ca-bundle` route. [api.md](api.md) §3 lists each one with
its limit.

Two structural facts:

1. **Every protocol route is rate-limited** through a
   `*trustedca.ACMERateLimiter`. new-account, account and key-change share one
   limiter; every other route has its own. An unlimited ACME endpoint is an
   unlimited certificate-issuance endpoint. The limits are constants in
   `RegisterRoutes`; no configuration key changes them.
2. **`ca-bundle` is the one route with no rate limiter** — it publishes the CA
   bundle, which is public information by design.

`trustedca` is the go-xkms ACME package, imported through the quicbaas SDK. The
platform hosts the server and does not implement the protocol.

## 4. Certificate lifecycle

The 13 gRPC RPCs are `GetCAInfo`, `InitCA`, `InstallCACertificates`,
`UninstallCACertificates`, `IssueCertificate`, `SignCSR`, `GetCertificate`,
`ListCertificates`, `RevokeCertificate`, `RenewCertificate`,
`VerifyCertificate`, `GetCRL`, `GetCABundle`.

**REST carries all 13.** `InitCA` is `POST /api/v1/ca/init` (scope
`ca:create`), `InstallCACertificates` is `POST /api/v1/ca/trust/install` and
`UninstallCACertificates` is `POST /api/v1/ca/trust/uninstall` (both scope
`trust:write`); `RenewCertificate` is
`POST /api/v1/ca/certificates/{serial}/renew` and `VerifyCertificate` is
`POST /api/v1/ca/certificates/verify` — see [api.md](api.md). Revocation is
`DELETE /api/v1/ca/certificates/{serial}` on the web service and
`POST /api/v1/ca/certificates/{serial}/revoke` on the daemon's REST listener.

## 5. The request fields REST maps itself

The web service's issue route reads the key algorithm from the gRPC message and
turns it into the CA's key parameters (`CAHandlers.IssueCertificate`,
`protoKeyParameters` in `pkg/webservice/v1/rest/ca/handlers.go`). `is_ca` and
`max_path_len` are fields of the message and reach the CA from there.

## 6. Invariants

1. **CA keys are created in the CA's key store, never handed to a transport.**
   They are KMS keys named
   `ca.<ca common name>.<key common name>.<rsa|ecdsa|ed25519>`
   (`QuicBaaSKeyStore.keyIDFromAttrs`). Where the KMS keeps a software key on
   disk, and how to back it up, is in [Configuration](#configuration).
2. **`InitCA` never re-keys.** On an initialised CA it answers "CA already
   initialised" with the CA's information; with `force` it is refused with
   `FailedPrecondition`.
3. **The web service's bundle and bootstrap routes are public.** A client uses
   them to establish trust before it has any; they must remain reachable
   without credentials. The gRPC, QUIC and MCP forms need `ca:read`.
4. **Revocation is durable and one-way.** There is no unrevoke RPC.
5. **ACME rate limiting is a security control**, not a courtesy.
6. **Every transport renews through `issuance.Renew`** (`pkg/ca/issuance/renew.go`):
   revoke without deleting the key, rotate the key under its name, remove the
   old certificate, issue on the rotated key. A revoke with `DeleteKeys` leaves
   the name reserved in the SDK KMS, and the issue then fails with
   `already_exists`.

## 7. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/webservice/v1/router/acme_test.go`, `pkg/webservice/v1/rest/ca/*_test.go` | Route registration, handler behaviour |
| Integration | `test/integration/ca/`, `test/integration/acme/` | End-to-end issuance; the acme suite's CLI leg asserts each verb's validation errors and its typed SDK-gap refusal ([cli.md §3](cli.md)), and `ErrCLINoACMEVerb` for operations with no verb |
| Device activation | `pkg/app/idevid_activation_test.go` | An enrolled device fetches its profile and activates over mTLS with its IDevID against the real enrollment hook, policy engine and device router; a second activation is a 404 and the port stays authorized |
| Transport parity | `pkg/api/daemon/ca_transport_parity_test.go` | Issue and get through the SDK on every transport return the gRPC service's certificate and send the CA the same request ([api.md](api.md) §2) |

## 8. Observability

Private key material must never reach a log. The adapters pass key IDs and
signatures between the CA and the KMS, not private keys.

---

## Configuration

The `certificate-authority:` configuration block (`trustedca.CAConfig`, re-exported from the stack).

### Configuration File

The CA configuration is part of the main platform configuration file:

```yaml
# /etc/trusted-platform/config.yaml

certificate-authority:
  # Index of the issuing CA in the identity array (0 = root, 1 = first intermediate)
  selected-ca: 1

  # Upstream field; platformd does NOT forward it (see note below)
  default-validity-days: 365

  # Add localhost names and the host's local addresses to the TLS certificates
  # of the web services (development). Other certificates do not get them.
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

#### Backing up CA state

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

### Identity Configuration

Each CA in the hierarchy is configured as an entry in the `identity` array.

#### Subject Configuration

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

#### Subject Alternative Names

`sans` takes `dns`, `ips`, `email` and `uris` (string lists) and
`hardware-module` (the RFC 4108 hardware module name for TPM/HSM device
identities).

#### Key Configuration

Each CA identity supports multiple keys for different algorithms and storage backends:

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
      # PKCS#8 RSA with PSS padding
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
          curve: P-256              # P-256, P-384, P-521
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
        ecc:
          curve: P-256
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

### Intermediate CA Configuration

The intermediate CA is the second entry in the `identity` array, after the root
CA. Only identity 0 and identity 1 are built: a `selected-ca` above 1 is refused,
and 0 with an intermediate configured selects 1.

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

### ACME Server Configuration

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
        - endorse-01          # EK certificate installation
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
        challenge: http-01    # Used only when this service's own ACME server is off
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

### EK Trust Anchors and the AK Root

> **Status: NOT YET IN EFFECT.** Neither part below can be configured with the
> pinned modules. go-xkms v0.17.0-alpha has no `TCGConfig`, and the
> `trustedca.CAConfig` of go-quicbaas v0.12.0-alpha has no EK trust-anchor
> field. Both parts arrive with the go-quicbaas release that exposes go-xkms
> `TCGConfig` through its CA builder. That release follows the move to
> go-xkms v0.49.1-alpha. This section records the anchor policy that
> the configuration must follow.

#### EK certificate trust anchors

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
challenge and the platform provisioning paths. Each issuance must follow a
residency challenge.

Provisioning follows TCG *TPM 2.0 Keys for Device Identity and Attestation*
v1.10 §6.1.2:

1. The EK certificate is verified against the anchor set (step 5b) before
   MakeCredential.
2. The IAK or IDevID certificate is issued only after ActivateCredential returns
   the nonce (steps 6-9).

#### The `ak-root` endorsement

No code sets an `ak-root` today. The attestation verifier must be seeded with an
`ak-root` endorsement that names the platform's AK issuer. Production code must
set the seed. Without an `ak-root`, the verifier must refuse admission, because
it cannot check AKs. It must accept only AK certificates from that issuer. TPM
residency must be verified before the verifier relies on any certificate that
carries TCG OIDs (TPM 2.0 Keys for Device Identity and Attestation 1.1 §4).

### Revocation and Extensions

There is no `revocation:`, `policy:` or `ca.database` block. Revocation
pointers and policy OIDs are set per identity:

| Key | Type | Meaning |
|-----|------|---------|
| `crl-distribution-points` | list | CRL URLs written into issued certificates |
| `crl-validity-days` | int | Validity of a generated CRL (default 7) |
| `ocsp-servers` | list | OCSP responder URLs written into issued certificates (AIA) |
| `issuing-certificate-urls` | list | Issuer certificate URLs (AIA) |
| `policy-identifiers` | list | Certificate policy OIDs |
| `max-path-length`, `max-path-length-zero` | int, bool | Path length constraint |
| `parent-ca` | string | CN of the parent CA, for an intermediate |

Certificates and revocation records are kept in the platform certificate store,
not a database ([architecture.md](architecture.md) §Persistence).

### Secrets

platformd does not expand environment variables in `config.yaml`. Passwords,
PINs and SRK authorization values are `kms://` references resolved through the
platform KMS (`?ensure=true` generates the value on first use).

### Example Configurations

#### Minimal Development Configuration

```yaml
certificate-authority:
  selected-ca: 1
  default-validity-days: 365
  require-key-password: true

  identity:
    - # Root CA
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

#### Production TPM Configuration

```yaml
certificate-authority:
  selected-ca: 1
  default-validity-days: 365
  require-key-password: true

  identity:
    - # Root CA with TPM-backed keys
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

### Configuration Validation

There is no `platformctl ca validate-config` and `ca init` has no `--dry-run`.
`platformctl ca init` initializes the CA from the loaded configuration. It never
replaces a CA that exists: `--force` is refused then. See [cli.md](cli.md).

---

## 9. Related

- [architecture.md](architecture.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/kms/`](../kms/) — the other half of the stack re-export frontage
- [`docs/device/`](../device/) — IDevID enrollment, which consumes issuance
- [`docs/eab/`](../eab/) — ACME External Account Binding credentials
- [`docs/dns/`](../dns/) — DNS-01 challenge records
- [acme.md](acme.md) — the ACME server, its challenges and its client
- [Configuration](#configuration) — every CA configuration key
- Certificates, CSRs and CRLs are DER on the wire and PEM in files. DER is the
  canonical variant of ASN.1's Basic Encoding Rules; for background see
  [A Warm Welcome to ASN.1 and DER](https://letsencrypt.org/docs/a-warm-welcome-to-asn1-and-der/).
