# ACME Server

> **Status: REFERENCE** · Last verified: 2026-12-23
> The stack's ACME server and the `webservices[].acme` configuration; the challenge handlers are go-xkms's ([architecture.md](architecture.md)).

The platform serves an RFC 8555 ACME server on every web service whose `acme`
block is enabled, with two extra challenge types for TPM device enrollment.

## Endpoints

All paths are under `/api/v1/acme` (`ACMERouter.RegisterRoutes`,
`pkg/webservice/v1/router/acme.go`).

| Path | Method | Purpose |
|------|--------|---------|
| `/directory` | GET | Server URLs and metadata |
| `/new-nonce` | HEAD, GET | Fresh nonce |
| `/new-account` | POST | Register an account |
| `/account/{id}` | POST | Read or update an account |
| `/key-change` | POST | Roll the account key |
| `/new-order` | POST | Request a certificate order |
| `/orders` | POST | List the account's orders |
| `/order/{id}` | POST | Order status |
| `/order/{id}/finalize` | POST | Submit the CSR |
| `/authz/{id}` | GET, POST | Authorization object |
| `/challenge/{id}` | POST | Accept a challenge |
| `/cert/{id}` | POST | Download the certificate |
| `/revoke-cert` | POST | Revoke a certificate |
| `/ca-bundle`, `/ca-bundle/{storeType}`, `/ca-bundle/{storeType}/{keyAlgo}` | GET | The CA bundle |

## Supported Challenge Types

`webservices[].acme.challenges` accepts these names and no others, and of them
`device-attest-01` only in a build that has its verifier:

| Challenge | Description | Use case |
|-----------|-------------|----------|
| `http-01` | HTTP validation under `/.well-known/acme-challenge/` | Web servers |
| `dns-01` | DNS TXT record validation | Hosts without a reachable HTTP port |
| `enroll-01` | TPM credential activation | IAK and IDevID issuance |
| `endorse-01` | EK certificate issuance | A TPM without a manufacturer EK certificate |
| `device-attest-01` | Device attestation | Not offered yet: this build has no verifier for it, so `platformd` does not start when it is listed |

`platformd` refuses to start when an enabled `acme` block lists
`device-attest-01` while it has no verifier, or any other name, including a
port-suffixed one such as `http-8080`; the error names the challenge
(`buildChallengeMap`, `pkg/daemon/commands/serve.go`). It also refuses
`device-attest.allow-not-secure` when `device-attest-01` is not listed. The
configurations under `configs/platform` list only what the build serves.

## enroll-01 Challenge Flow

1. The client creates an order whose identifier has type `permanent-identifier`,
   then reads the authorization and picks its `enroll-01` challenge.
2. The client's TPM creates the IDevID key. The client builds a TCG-CSR-IDEVID
   that carries the attestation key (IAK), the IDevID public area, the TPM's
   certification of the IDevID key and the EK certificate.
3. The client serves the packed TCG-CSR-IDEVID, base64url-encoded, at
   `/.well-known/acme-challenge/{token}` over plain HTTP and accepts the
   challenge.
4. The server fetches it with a GET and verifies it.
5. The server makes a credential for the client's TPM and POSTs the credential
   blob and the encrypted secret to `/.well-known/acme-activation/{token}` on
   the client.
6. The client recovers the secret with `TPM2_ActivateCredential` and returns it
   in the response to that POST. The challenge is valid when the secret matches.
7. The client finalizes the order with the same TCG-CSR-IDEVID.
8. The client downloads the result with a POST to `/cert/{id}`. The PEM holds
   the IAK certificate, then the IDevID certificate, then the issuing chain.

## IDevID Certificate Content

| Field | Value |
|-------|-------|
| Subject CN | `<product model>-<product serial>` |
| Subject organization, unit, country, locality, province | Taken from the CA certificate |
| Subject `serialNumber` | The product serial |
| Key usage | `digitalSignature` |
| Subject alternative names | `hardwareModuleName` (hardware type 2.23.133.1.2, TPM 2.0) and `permanentIdentifier` (assigner 2.23.133.12.1), both derived from the EK certificate |
| Platform model | 2.23.133.2.5, when the request carries a product model |

A TCG-CSR-IDEVID from which the two alternative names cannot be derived is
refused.

## Rate Limiting

The router sets the limiters below (`ACMERouter.RegisterRoutes`). Each counts
per client: the account key ID of the signed request, or the client IP address
when there is none. The limits are fixed in code, not configurable.

| Route (under `/api/v1/acme`)        | Limit                 |
|-------------------------------------|-----------------------|
| `/new-account`, `/account/{id}`, `/key-change` | 100 per hour (shared limiter) |
| `/new-nonce`                        | 1000 per minute       |
| `/new-order`                        | 500 per hour          |
| `/order/{id}/finalize`              | 500 per hour          |
| `/order/{id}`                       | 100 per minute        |
| `/orders`                           | 100 per minute        |
| `/authz/{id}`                       | 100 per minute        |
| `/challenge/{id}`                   | 100 per minute        |
| `/cert/{id}`                        | 100 per hour          |
| `/revoke-cert`                      | 50 per hour           |
| `/directory`                        | 1000 per hour         |

`/ca-bundle` has no limiter.

## Configuration

ACME is configured per webservice in the platform configuration:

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
        - http-01             # Standard HTTP validation (RFC 8555)
      external-account-required: false   # true requires external account binding

    jwt:
      expiration: 60      # Token expiration in minutes (1 hour default)
      issuer: trusted-platform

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

    # TLS key for this webservice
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
        challenge: http-01    # ACME challenge type
        renew: 15             # Renew when N days remain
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

## Cross-Signed Certificates

A web service can hold a second certificate for the same key from another ACME
directory, for example a public CA:

```yaml
    certificate:
      acme:
        challenge: http-01
        cross-sign:
          directory: https://acme-staging-v02.api.letsencrypt.org/directory
          challenge: http-01
```

After the platform CA has issued the web service's TLS certificate, the platform
sends a CSR for the same key to the `cross-sign` directory. A failure is logged
as a warning and the web service keeps its platform-issued certificate.

## Error Responses

| Error Type              | HTTP Code | ACME Error Type              |
|-------------------------|-----------|------------------------------|
| Malformed request       | 400       | malformed                    |
| Bad CSR                 | 400       | badCSR                       |
| Bad nonce               | 400       | badNonce                     |
| Unauthorized            | 401       | unauthorized                 |
| External account binding required | 401 | externalAccountRequired  |
| Order not ready         | 403       | orderNotReady                |
| Account does not exist  | 404       | accountDoesNotExist          |
| Rate limited            | 429       | rateLimited                  |
| Server error            | 500       | serverInternal               |

The `type` field carries the ACME error type with the prefix
`urn:ietf:params:acme:error:`.

## Client Configuration

The platform's own ACME client is configured under `acme.client`:

```yaml
acme:
  client:
    directory: https://server.example.com:9443/api/v1/acme/directory
    account:
      email: hostmaster@example.com
      key:
        # TPM 2.0 ECDSA account key
        algorithm: ECDSA
        cn: acme-account
        debug: true
        hash: SHA-256
        password: "kms://acme/account-key/password?ensure=true&len=32&enc=raw"
        platform-policy: true
        ecc:
          curve: P-256
        signature-algorithm: ECDSA-SHA256
        store: tpm2
        # Alternative: PKCS#8 RSA w/ PSS
        # algorithm: RSA
        # cn: acme-account
        # hash: SHA-256
        # password: "kms://acme/account-key/password?ensure=true&len=32&enc=raw"
        # platform-policy: true
        # rsa:
        #   size: 2048
        # signature-algorithm: SHA256-RSA
        # store: software
      register: true
```

## Related Documentation

- [User guide](user.md) - CA overview
- [Architecture](architecture.md) - CA hierarchy
- [Configuration](engineering.md#configuration) - Full configuration reference
- [TPM Attestation](../tpm/attestation.md) - Attestation details

## References

- [RFC 8555](https://tools.ietf.org/html/rfc8555) - ACME Protocol
- [draft-acme-device-attest](https://datatracker.ietf.org/doc/html/draft-acme-device-attest-03) - Device Attestation
- [TCG TPM 2.0 Keys for Device Identity](https://trustedcomputinggroup.org/wp-content/uploads/TPM-2p0-Keys-for-Device-Identity-and-Attestation_v1_r12_pub10082021.pdf)
