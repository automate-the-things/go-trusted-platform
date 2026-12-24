# Certificate Authority — Using It

> **Status: REFERENCE** · Last verified: 2026-12-23
> Issuing, renewing and revoking certificates on the platform. Internals are in
> [engineering.md](engineering.md).

---

## What this is

The platform hosts a CA and a full ACME (RFC 8555) server, so every identity on
the platform — nodes, devices, workloads, services — can get a certificate
without a human in the loop.

**The platform does not implement the CA.** It hosts the stack's CA and exposes
it as the product's certificate surface. That matters when something is missing:
the fix is almost never in this repository.

---

## Prerequisites

1. A control plane with a CA configured.
2. **The CA initialised.** `platformctl ca info` tells you whether it is.
3. For ACME clients: the CA bundle, so the client can trust the ACME server
   before it has a certificate of its own.

---

## Getting trust material first

A client that has no trust yet has no credential either, so the bootstrap route
answers anyone, with the CA bundle as a PEM file:

```bash
curl -sk https://ca.example.com/api/v1/ca/bootstrap > ca-bundle.pem
openssl x509 -in ca-bundle.pem -noout -fingerprint -sha256
```

`-k` is there because the client cannot verify the server yet. **Compare the
fingerprint with one you obtained another way** before you trust the file.

Or from the CLI:

```bash
platformctl ca bundle --output ./ca-bundle.pem
```

The routes `/api/v1/ca/bundle`, `/api/v1/ca/root` and `/api/v1/ca/intermediate`
are public too, but they answer JSON, not a PEM file. [api.md](api.md) §2 lists
what each one returns.

---

## Issuing a certificate directly

```bash
platformctl ca issue web-01.example.com pkcs8 RSA-2048 \
    --valid-days 90 \
    --sans-dns web-01.example.com,web.example.com \
    --ext-key-usage serverAuth

platformctl ca list
platformctl ca certificate 0a1b2c3d --pem
```

**Short validity is the point of having automated issuance.** 365 days is the
default; if a certificate is renewed automatically, 90 or less costs you nothing
and shrinks the window a compromised key is useful for.

---

## Issuing via ACME — the normal path

ACME is how devices and services should get certificates, because it renews
without anyone deciding to.

```bash
platformctl acme register --email ops@example.com

platformctl acme renew \
    --directory https://ca.example.com/api/v1/acme/directory \
    --cn web-01.example.com --challenge dns-01 \
    --sans-dns web-01.example.com
```

**Always pass `--directory` explicitly.** Its built-in default points at a local
development address, which is the wrong server in every real deployment.

**Today these commands check their input and then refuse**, because platformd
has no ACME call for them to use; see [cli.md §3](cli.md#3-platformctl-acme).
Any standard ACME client can use the directory URL directly. The server itself
is described in [acme.md](acme.md).

### The challenge type is the interesting choice

| Challenge | Proves |
|---|---|
| `http-01` | Control of a web path |
| `dns-01` | Control of a DNS record ([`docs/dns/`](../dns/)) |
| `endorse-01` | The device's TPM endorsement |
| `enroll-01` | TPM credential activation of the enrolling key |
| `device-attest-01` | Device attestation. **Not offered yet**: this build has no verifier for it |

The last three are what make this a trusted-computing CA: a device proves **what
it is**, from hardware, rather than proving it can write a file or a DNS record.
Pair them with `--authz permanent-identifier`.
`acme renew --challenge` does not accept `enroll-01` yet; it accepts a
`device-01` that the stack's ACME server does not offer.

Those challenge handlers are the stack's, not this repository's — see
[`docs/device/`](../device/) for the enrollment side.

### Rotating an account key

```bash
platformctl acme rotate-key
```

The account key is the credential that controls every certificate the account
has ordered. Rotate it on the same schedule you would rotate any other
long-lived credential.

---

## Renewing

```bash
platformctl ca renew 0a1b2c3d --days 90
```

Renewal revokes the old certificate, rotates its key to new material under the
same key name, and issues the new certificate on that key. Renewing the same
certificate again works the same way.

You can renew at any time; the certificate does not have to be near expiry.
Renewal is therefore also the answer to a suspected key exposure: the old key
is replaced and the old certificate is revoked in the same step.

**Do not pass `--force` for a TLS certificate.** It does not control when a
certificate can be renewed; it leaves the old certificate's DNS names, IP
addresses and email addresses out of the new one.

Over REST, renewal is `POST /api/v1/ca/certificates/{serial}/renew`.

---

## Revoking

```bash
platformctl ca revoke 0a1b2c3d
platformctl ca crl --entries
platformctl ca crl export --output ./ca.crl
```

Two things to get right:

**A reason given with `--reason` does not reach the CRL.** If relying parties must
see one, revoke over REST with `DELETE /api/v1/ca/certificates/{serial}`, which
records it. Choose it honestly: `ca-compromise` in particular says the CA itself
is untrustworthy.

**`--delete-keys` is separate and irreversible.** Revocation marks the
certificate; deleting removes the key pair. Do not reach for it reflexively —
you may need the key to prove something about the past.

There is no unrevoke.

---

## Verifying

```bash
platformctl ca verify ./web-01.pem
```

The CRL and expiry checks are both on by default. `--crl=false` skips the CRL. An
expired certificate fails even with `--expiry=false`, because the chain check
itself refuses it.

---

## Installing the CA into a system trust store

```bash
platformctl ca install-ca-certificates
platformctl ca uninstall-ca-certificates
```

Both act on the host platformd runs on, not on the machine you type the command
on. Install writes the certificate files; run `sudo update-ca-certificates` on
that host afterwards to put them into effect. Both are safe to repeat. Uninstall
removes only what the platform installed.

To trust the CA on any other host, write the bundle there yourself:

```bash
platformctl ca bundle | sudo tee /usr/local/share/ca-certificates/platform.crt
sudo update-ca-certificates
```

Adding a CA to a machine's trust store means that CA can impersonate anything
to that machine — a reasonable thing to do on a platform node, and a decision
worth being deliberate about elsewhere.

---

## Troubleshooting

**Every CA route returns 503.**
This node has no CA. Check the CA section of its configuration
([configuration.md](configuration.md)).

**An ACME operation returns 429.**
The rate limiter. Every ACME route but the CA bundle is limited per client, and
registering, changing and re-keying an account share one limit of 100 requests an
hour. That is a control, not a fault: back off rather than retrying tightly.

**`ca init` says the CA is already initialised.**
It is, and nothing was changed. `--force` is refused: a CA cannot be replaced
this way.

**A revoked certificate still shows as valid in `ca list`.**
The list shows only the validity dates, and it does not apply `--status`,
`--issuer` or `--page`. Use `ca crl --entries` or `ca verify`.

**`ca issue` and `acme renew` disagree about SAN flags.**
They do. `ca issue` takes `--sans-dns` / `--sans-ips` / `--sans-email` as
comma-separated strings; `acme renew` takes `--sans-dns` / `--sans-ip` /
`--sans-email` as repeatable arrays. Singular versus plural, and different
types.

**Something is missing from the CA surface.**
It is almost certainly missing upstream, in the stack's CA. The platform hosts that
CA; it does not implement one.

---

## Two things to be aware of

Every operation needs a permission: `certs:generate` to
issue or renew, `certs:revoke` to revoke, `certs:read` and `certs:list` to read
certificates, and `ca:read` for the CA's info, CRL and bundle, except over REST,
where those three are public. See [api.md](api.md) §4.

`ca sign-csr` certifies a KMS key for code signing — the fleet key every
netbooted device's boot chain trusts. **Only the platform admin may run it**:
root on the platformd host, or a platform token granting `ca:sign-csr`, which
`certs:generate` does not include. The CSR must name the KMS key and nothing else.
See [cli.md](cli.md).

---

## Where to go next

- [cli.md](cli.md) — every verb and flag
- [api.md](api.md) — every capability on every transport, and the gaps
- [architecture.md](architecture.md) — what this repo does and does not own
- [`docs/device/`](../device/) · [`docs/eab/`](../eab/) · [`docs/dns/`](../dns/) ·
  [`docs/kms/`](../kms/)
