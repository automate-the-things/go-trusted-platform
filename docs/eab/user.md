# ACME External Account Binding — Using It

> **Status: NORMATIVE** · Scope: `pkg/eab/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## What this is

An **EAB credential** is a one-off password you hand to a machine before it
exists on your network, so the platform can tell an expected machine from an
impostor that read the same serial number off a sticker.

It is a pair:

- **Key ID** — a public-ish identifier. Naming it in a log is fine.
- **HMAC key** — the secret. Whoever has it can enroll as that device profile.

The name comes from ACME's *External Account Binding* (RFC 8555 §7.3.4), which
solves the same problem for certificate accounts. Here the pair also gates the
platform's pre-enrollment flow: fetching a machine's configuration, and asking
the control plane to sign a Secure Boot key on its behalf.

---

## Before you start

1. **The platform must be QuicBaaS-backed.** If it is not, every EAB call
   returns *service unavailable* — there is nowhere to store credentials.
2. **You need a device profile.** A credential is bound to one
   ([`docs/device/`](../device/)).
3. **You need a way to call the API.** There is **no `platformctl eab`
   command** — see [cli.md](cli.md). Use the REST API, the Go SDK, the
   JavaScript SDK, an MCP client, or the desktop GUI.
4. **You need the right permission.** See [Who may do what](#who-may-do-what).

---

## Issue a credential

```bash
curl -sX POST https://platform.example.com:8443/api/v1/eab/credentials \
  -H "Authorization: Bearer $PLATFORM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
        "profile_id": "4242",
        "tenant_id": "platform",
        "expires_in_seconds": 86400
      }'
```

The response is the **only** time you will see the HMAC key:

```json
{
  "code": 201,
  "error": "",
  "success": true,
  "payload": {
    "credential": {
      "id": "1234567890",
      "keyId": "REPLACE_WITH_KEY_ID",
      "hmacKey": "REPLACE_WITH_BASE64URL_HMAC",
      "profileId": "4242",
      "tenantId": "platform",
      "status": "EAB_CREDENTIAL_STATUS_ACTIVE",
      "expiresAt": "2026-08-19T12:00:00Z",
      "createdAt": "2026-08-18T12:00:00Z",
      "usedAt": null
    },
    "timestamp": "2026-08-18T12:00:00Z"
  }
}
```

**Capture it now.** Every later read — get, list, validate — returns the
credential with an empty `hmacKey`. After that, only the QR code and the
enrollment URL carry the key.

Every REST answer has this envelope: read the result from `payload`. Answers
spell field names like `keyId`; requests accept that spelling and `key_id`.

Two options worth setting explicitly:

- **`expires_in_seconds`.** Omit it or send `0` and the credential **never
  expires**. There is no built-in default. For an install window, hours is
  usually right.
- **`hmac_key_length`.** Omit it for 32 bytes. Anything from 1 to 31 is
  rejected; 32 is the floor.

---

## Get it onto the machine

Two shapes, same credential.

**QR code** — for a technician standing at a console:

```bash
curl -s "https://platform.example.com:8443/api/v1/eab/credentials/1234567890/qrcode?size=512" \
  -H "Authorization: Bearer $PLATFORM_TOKEN" \
  | jq -r .payload.qrCode | base64 -d > enroll.png
```

The answer is JSON; `payload.qrCode` is the PNG in base64. `size` is in
pixels and defaults to 256. The code holds a small JSON document:

```json
{"kid": "...", "hmac_key": "...", "profile_id": 4242, "tenant_id": "platform"}
```

A credential that expires also has `expires_at`.

**Enrollment URL** — for a browser or a paste buffer:

```bash
curl -s https://platform.example.com:8443/api/v1/eab/credentials/1234567890/url \
  -H "Authorization: Bearer $PLATFORM_TOKEN"
```

The URL is the platform's own address with `kid`, `hmac` and `profile` in the
query string. Add `?path=/some/path` to the call to put a path in the URL; that
form leaves `profile` out.

The HMAC key travels in the query string of that URL. Query strings end up in
proxy logs, browser history and `Referer` headers — prefer the QR code.

The HMAC key is `base64url` without padding everywhere.

---

## Use it during install

The installer presents the pair on every pre-enrollment call:

```bash
platformctl provision fetch-config \
    --server-url https://platform.example.com:8443 \
    --ek-serial ABC123 \
    --mac 00:11:22:33:44:55 \
    --eab-kid REPLACE_WITH_KEY_ID \
    --eab-hmac REPLACE_WITH_BASE64URL_HMAC \
    --output /tmp/platform-config.yaml
```

All six flags are required. The device must match the device profile that the
credential was issued for; otherwise the server refuses the request with 403.

Exit code `2` is not a failure — it means that the server has the request and
that the device waits for approval. Follow it with:

```bash
platformctl provision interactive \
    --server-url https://platform.example.com:8443 \
    --ek-serial ABC123 --mac 00:11:22:33:44:55 \
    --eab-kid REPLACE_WITH_KEY_ID \
    --eab-hmac REPLACE_WITH_BASE64URL_HMAC \
    --output /tmp/platform-config.yaml --timeout 600
```

which prints an approval address for the operator to open and polls every 5 seconds.

---

## Retire it when the machine is up

Nothing does this for you.

```bash
# The machine enrolled successfully — burn the credential.
curl -sX POST https://platform.example.com:8443/api/v1/eab/credentials/1234567890/used \
  -H "Authorization: Bearer $PLATFORM_TOKEN"

# The credential leaked, or the install was abandoned — kill it now.
curl -sX POST https://platform.example.com:8443/api/v1/eab/credentials/1234567890/revoke \
  -H "Authorization: Bearer $PLATFORM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"revoker_id": "98765"}'
```

Neither can be undone: nothing makes a credential active again.

Sweep expired ones periodically:

```bash
curl -sX POST https://platform.example.com:8443/api/v1/eab/credentials/cleanup \
  -H "Authorization: Bearer $PLATFORM_TOKEN" \
  -H "Content-Type: application/json" -d '{"tenant_id": "platform"}'
```

Cleanup deletes the expired credentials of your own tenant permanently. Each
tenant runs its own.

There is no background expiry job. Expired credentials sit in the store,
correctly refusing to validate, until something calls cleanup.

---

## Check one without using it

```bash
curl -sX POST https://platform.example.com:8443/api/v1/eab/credentials/validate \
  -H "Authorization: Bearer $PLATFORM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"key_id": "REPLACE_WITH_KEY_ID", "hmac_key": "REPLACE_WITH_BASE64URL_HMAC"}'
```

**A rejection comes back as HTTP 200** with `"valid": false` and an
`errorMessage` in `payload`. Check `payload.valid`, not the status code. An
`hmac_key` that cannot be decoded as base64 is a bad request and returns 400.
Validating does **not** consume the credential — only `used` does that.

---

## Troubleshooting

**Every EAB call returns 503 / "eab service not configured".**
The platform is not QuicBaaS-backed. There is no credential store, so nothing to
serve. Fix the deployment, not the request.

**The enrollment URL returns 400 "base URL not configured".**
The platform has no fully qualified domain name configured, so it cannot build
a link to itself. The QR code does not need it and still works.

**The call returns 403.**
Your token does not have the permission, or the credential or the `tenant_id`
belongs to another tenant. See [Who may do what](#who-may-do-what).

**Enrollment fails with "credential expired".**
The credential passed the lifetime you gave it in `expires_in_seconds`. The
clock is the server's. Issue a new credential.

**Enrollment fails with a profile mismatch (403).**
The credential is valid, but it was issued for another device profile or
another tenant than the one this device resolves to. Issue a credential for the
right profile.

**Enrollment fails with "credential already used".**
Somebody marked the credential as used. The platform never does this by itself.
Issue a fresh credential.

**Enrollment fails with "invalid credential: HMAC key mismatch".**
The KeyID exists and the key does not match. Almost always a transcription
error.

**Enrollment fails with an "illegal base64 data" message.**
The key is `base64url` **without** padding. Do not add `=`.

**Enrollment fails with "credential not found".**
The KeyID itself is wrong, or the credential was deleted (not revoked —
deleted).

**You cannot find the HMAC key anywhere.**
The create response is the only one that shows it as a field. The QR code and
the enrollment URL still contain it. If you cannot use those, issue a new
credential and revoke the old one.

---

## Who may do what

| You want to | Permission |
|---|---|
| Get, list or validate credentials; get the QR code or the enrollment URL | `eab:read` |
| Issue or revoke a credential, or mark it as used | `eab:write` |
| Delete a credential | `eab:delete` |
| Clean up expired credentials | `eab:write`; over QUIC, `eab:delete` |

These permissions apply to gRPC, QUIC and MCP. The REST API needs the `admin`
role instead. A caller without the permission is refused.

**Guard `eab:write` and `eab:read` alike.** The create response contains a live
HMAC key, and so do the QR code and the enrollment URL.

**You see only your own tenant.** If you leave out `tenant_id`, the platform
uses your tenant. If you name another tenant, or a credential of another
tenant, the call is refused. The same holds for the platform's system tenant. An
operator on the local Unix socket (root, or the user the daemon runs as) works in
the system tenant, and is refused when the daemon has no system tenant
configured. A list or a cleanup covers one tenant only.

---

## Where to go next

- [cli.md](cli.md) — the flags that consume a credential
- [api.md](api.md) — every capability on every transport
- [architecture.md](architecture.md) — why the pair exists and what it is trusted for
- [`docs/ca/`](../ca/) · [`docs/device/`](../device/) · [`docs/provisioning/`](../provisioning/)
