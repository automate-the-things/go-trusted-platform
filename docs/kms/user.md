# Key Management — Using It

> **Status: REFERENCE** · Last verified: 2026-12-23
> Working with keys, secrets and cryptographic operations on the platform.

---

## What this is

The platform's key-management surface: generate and rotate keys, encrypt,
decrypt, sign, verify, mint data-encryption keys, and store secrets — all
against whatever backend the deployment uses (hardware TPM, PKCS#11, a cloud
KMS, or software).

---

## Two things to know first

### 1. Some of `platformctl kms` refuses

These verbs exist in `--help`, parse their flags and then exit 1 with a typed
error:

- **`kms key import`, `export`, `unwrap` and `backend-test`** are not
  implemented ([cli.md](cli.md) §8).
- **`kms secrets watch`** is an SDK gap ([cli.md](cli.md) §7).

The rest of `kms key`, `kms crypto` and `kms dek` works. Some `kms secrets` verbs
depend on the server ([Secrets](#secrets)). [cli.md](cli.md) §2 has the full tree.

### 2. Which backend are you on?

```bash
platformctl kms status
```

Backend status tells you whether keys are in hardware, in a cloud KMS, or in
software. Everything else you conclude about key custody depends on that answer.

---

## Working with keys

```bash
platformctl kms key generate tenant-a-kek --algorithm aes-256 --purpose encrypt,decrypt
platformctl kms key metadata get tenant-a-kek --output json
platformctl kms key list
platformctl kms key rotate tenant-a-kek
platformctl kms key delete old-kek --pending-days 30
```

**Rotate on a schedule.** Rotation creates a new key version; it does not
re-encrypt your data, so it is cheap. There is no reason to leave a key
unrotated for years. To move existing ciphertext onto the new version without
exposing plaintext, run `kms crypto rewrap` over it.

---

## Encrypting, signing and the hash/HMAC distinction

```bash
platformctl kms crypto encrypt --key-id tenant-a-kek --input backup.tar --output backup.tar.enc
platformctl kms crypto decrypt --key-id tenant-a-kek --input backup.tar.enc --output backup.tar
platformctl kms crypto sign    --key-id release-signer --input release.tar.gz --output release.sig
platformctl kms crypto verify  --key-id release-signer --input release.tar.gz --signature-file release.sig -o json
platformctl kms crypto hmac generate --key-id webhook-mac --input payload.json --output payload.mac
platformctl kms crypto hmac verify   --key-id webhook-mac --input payload.json --hmac-file payload.mac -o json
platformctl kms crypto hash   --input release.tar.gz --algorithm sha3-256
platformctl kms crypto random --bytes 32
platformctl kms key algorithms
```

**A failed `verify` exits 1** after printing `valid: false`, so a script can
test the exit code.

**`crypto hash` is unkeyed. `crypto hmac` is keyed.** A hash proves a message has not
changed by accident. An HMAC proves it came from someone holding the key. If you
reach for `hash` where you needed `hmac`, you have an authentication check that
authenticates nothing — and it will look like it works.

---

## AEAD safety limits

AES-GCM has a limit on how many times one key may be used before nonce reuse
becomes probable. Crossing it is not a slow degradation — it is a break in the
encryption's guarantees.

**For a data-encryption key** you can set the limits and watch the use:

```bash
platformctl kms dek set-safety /tenant/myapp/default --max-operations 1000000 --warn-percent 80
platformctl kms dek status /tenant/myapp/default
```

**For a KMS key there is no such command and no API** ([cli.md](cli.md) §10).
Rotate high-volume keys on a schedule rather than waiting to see a limit
approach.

---

## Secrets

`platformctl kms secrets` ([cli.md](cli.md) §7) and the API serve them:

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
     https://platform.example.com/api/v1/kms/secrets \
     -d '{"name":"api-token","value":"s3cret"}'
curl -s -H "Authorization: Bearer $TOKEN" \
     https://platform.example.com/api/v1/kms/secrets/api-token
```

Versions, rollback and rotation policy are all there, on every transport,
embedded mode included.

**Scheduled rotation needs a recorded spec.** An enabled rotation policy makes
the server replace the secret's value with a new random value at each
interval. It is accepted only for a secret stored with the tags
`auto_generated=true`, `spec_length` (1 to 4096) and `spec_encoding` (`base64`,
`hex`, `numeric` or `raw`); for any other secret it is refused with `no
recorded secret spec to make a rotated value` and the policy stays disabled.
Disabling a policy always works.

```bash
platformctl kms secrets store db-password --value "$(openssl rand -base64 32)" \
  --tag auto_generated=true --tag spec_length=32 --tag spec_encoding=base64
platformctl kms secrets policy set db-password --interval 24h --retain-versions 10
```

**A secret belongs to your tenant.** You read, list, change and delete the
secrets of the tenant you signed in to, and another tenant can use the same name
for a secret of its own. A name that only another tenant holds answers
`NotFound`. The REST routes above are for administrators of the system tenant;
callers of other tenants use gRPC, QUIC or MCP.

---

## Data encryption keys

```bash
platformctl kms dek create /tenant/myapp/default
platformctl kms dek list --prefix /tenant/myapp --recursive
platformctl kms dek status /tenant/myapp/default
platformctl kms dek rotate /tenant/myapp/default
platformctl kms dek delete /tenant/myapp/default
```

Each tenant's encryption is built on a DEK — see [`docs/tenant/`](../tenant/).

---

## YubiKey factory defaults

Change all three before a key goes into service.

| Credential | Factory value |
|---|---|
| PIN | `123456` |
| PUK | `12345678` |
| Management key | `010203040506070801020304050607080102030405060708` (Triple-DES up to firmware 5.6, AES-192 from 5.7) |

The PIV slots:

| Slot | Holds |
|---|---|
| 9A | PIV authentication: user login |
| 9C | Digital signature: email, files, executables |
| 9D | Key management: decryption |
| 9E | Card authentication: building access |
| 82–95 | Twenty retired key-management slots, for decrypting older data (firmware 4.0 and later) |
| F9 | Attestation: proves that a key in 9A, 9C, 9D or 9E was generated on the device (firmware 4.3 and later) |

Yubico documents the
[PIN, PUK and management key](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html),
the [OTP protocol](https://developers.yubico.com/OTP/OTP_Walk-Through.html), the
[API key](https://upgrade.yubico.com/getapikey/) its OTP validation service
needs, and
[how many accounts one key can hold](https://support.yubico.com/hc/en-us/articles/360013790319-How-many-accounts-can-I-register-my-YubiKey-with).

---

## Troubleshooting

**A verb says "not yet implemented".**
It is one of the four in [cli.md](cli.md) §8.

**A `kms secrets` verb says `unknown method`.**
The platformd you are calling runs its embedded KMS, which does not serve that
verb. See [Secrets](#secrets).

**Everything on REST returns 503.**
The KMS is not configured on that server.

**A decrypt fails after a rotation.**
It should not: rotation keeps the old version unless you pass
`--retain-old=false`, and existing ciphertext still needs that version until you
run `kms crypto rewrap` over it. Check whether the key was *revoked* or disabled
rather than rotated.

---

## Permissions

Over gRPC and MCP, key and DEK operations require a `kms` scope and secret
operations a `secrets` scope. A token without it is refused with
`PermissionDenied`. The scope of each operation is in [api.md](api.md) §2–§4 and
§6.

---

## Where to go next

- [cli.md](cli.md) — what works, what does not
- [api.md](api.md) — every capability on every transport, and the gaps
- [`docs/ca/`](../ca/) · [`docs/tenant/`](../tenant/) ·
  [`docs/registry/`](../registry/) · [`docs/secrets/`](../secrets/)
