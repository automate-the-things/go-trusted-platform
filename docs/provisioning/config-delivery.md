# Config Delivery (Post-Bootstrap / Production)

> **Status: REFERENCE** · Last verified: 2026-12-27
> Post-bootstrap (production) config delivery: how installed devices fetch
> config from a running control plane over authenticated HTTPS, with DANE,
> Noise or SPKI trust bootstrap and EAB authentication.

Bootstrap-time config delivery (during `platformctl bootstrap run`, before
the target has a TLS trust store, over plain HTTP on a private deployer
network, keyed by MAC address) and the overview that ties both flows
together are in
[`docs/architecture/bootstrap-flow.md`](../architecture/bootstrap-flow.md).

Config delivery lets a device fetch its platform configuration from a server before ACME enrollment and IDevID issuance.

## Trust Model

At boot time, the device has no TLS trust store and no client certificate. Trust is established in two steps:

1. **Trust Bootstrap**: `platformctl bootstrap trust` runs the platform resolver (`pkg/trust`, built on `go-quicbaas/sdk/go/xkms/trust/resolver`) to verify the server via DANE (TLSA DNS records), Noise_NK, SPKI pinning or an embedded bundle (`--strategy auto|dane|noise|spki|embedded`)
2. **Config Fetch**: Once CA trust is established, the device fetches its config over verified HTTPS, authenticated via EAB credentials

## Authentication

Config delivery uses EAB (External Account Binding) credentials for authentication. The device sends its EAB key ID and HMAC key (`eab_hmac`, **unpadded base64url**: the server decodes it with `base64.RawURLEncoding`), which the server validates against the EAB credential store. `eab_key_id`, `eab_hmac`, `nonce` and at least one of `ek_serial` / `mac_address` are required (400 otherwise). The nonce is checked before the EAB credential (`verifyNonceAndEAB`, `pkg/provisioning/configdelivery/service.go`). A failed EAB check answers 401 on `/provisioning/config` and 403 on `/provisioning/sign`.

A nonce mechanism prevents replay attacks:
1. Device requests nonce: `GET /api/v1/provisioning/config/nonce`
2. Device includes nonce in config request
3. Server validates nonce (single-use, 5-minute TTL; `NonceStore`, `pkg/provisioning/configdelivery/nonce.go`)

## Device Identification

The server identifies which config to deliver using (`DeviceProfileDAO.FindConfigForDevice`,
`pkg/storage/quicbaas/device_profile.go`):

| Priority | Method | Matched | Use Case |
|----------|--------|---------|----------|
| 1 | TPM EK Serial | request `ek_serial` | Hardware TPM devices, vTPM bundles |
| 2 | Exact MAC | request `mac_address` | Non-TPM devices, virtual machines |
| 3 | Prefix Match | request `mac_address` against the profile's `match_rules` | Fleet provisioning with common prefixes |

### EAB Credential Binding

An EAB credential is issued for one device profile in one tenant, and it only
works for that device. After the profile is resolved, config delivery and
remote signing require the validated credential's `ProfileID` to be the
resolved profile's, and — when the profile names a tenant — its `TenantID` to
be the profile's. A credential presented by a device that resolves to another
profile is refused with HTTP 403
(`configdelivery: eab credential is not bound to this device's profile`); it never opens a
pending session and never gets a digest signed. On `/provisioning/config` a
validated credential from a device that resolves to no profile at all is
refused with the same 403; on `/provisioning/sign` no matched profile is a 409
(see below).

A pending session is therefore opened in two cases only: no profile service is
wired, or no EAB service is wired (`ServiceParams.EABService` nil) and no
profile matches the device. The daemon and the webservice wire both from
the service registry when the registry holds them (`pkg/api/daemon/daemon.go`,
`pkg/webservice/v1/registry.go`); with no EAB service the EAB fields are still
required but are **not validated**.

### EK Certificate Binding

After a profile is matched, the delivered config is cryptographically bound to
the device's hardware Endorsement Key. When the matched profile carries a
prestaged EK certificate (`DeviceProfile.EKCert`, PEM), the device MUST present
its EK certificate in `ek_cert` (standard-base64-encoded DER); the server parses
both certificates and compares their **public keys** (`PublicKey.Equal`, covering
RSA / ECDSA / Ed25519). A missing presented certificate is rejected with HTTP
403 (`configdelivery: ek certificate required for hardware-bound profile`), a
public-key mismatch with HTTP 403 (`configdelivery: ek certificate public key
mismatch`), and an undecodable presented certificate with HTTP 400.

EK matching is **enforced by default** (`ServiceParams.RequireEKMatch`, nil meaning true). With
enforcement on, a matched profile with no prestaged EK certificate is rejected
(there is nothing to verify against). An admin relaxes it in the platform
config:

```yaml
provisioning:
  require-ek: false
```

Unset (or `true`) keeps it enforced; both production constructors (the
daemon and the webservice registry) pass the key through
`configdelivery.Settings.Apply`. With `require-ek: false` the service falls
back to EK-serial / MAC matching when the matched profile has no prestaged
EK certificate; a prestaged certificate is still binding even with
enforcement off.

### First Use of a Bootstrapped Node's EK

A profile with `ek_first_use` set (`DeviceProfile.EKFirstUse`) and no
prestaged EK accepts the first EK certificate its device presents, with
enforcement on: the service pins that certificate on the profile and clears
the flag in one save (`ProfileService.PinFirstUseEK`), so every later request
is bound to it like a prestaged one. A first-use profile whose request
carries no EK certificate is refused as above; a second, different EK after
the pin fails the public-key match (403). The pin happens on the first
`POST /api/v1/provisioning/config` or `POST /api/v1/provisioning/sign`
of that device. A pin the store refuses fails the request with
`ErrEKFirstUsePinFailed` (`configdelivery: pinning the first-use ek
certificate on profile <id> failed: …`); its cause is
`device.ErrEKFirstUseSpent` when a concurrent request pinned the profile
first. Pins are ordered across the
cluster, not per process: before the save, the pin creates the profile's
first-use key (`/gtp/device/profiles/<id>/ek-first-use`) in the QuicBaaS
ParameterStore with `Overwrite: false` (on an embedded QuicBaaS service, whose
transport serves no ParameterStore, a KV transaction that writes the key only
if it does not exist), which the store grants to one caller only, so of two control-plane nodes racing one profile exactly one pins. A
pin whose save fails gives the key back.

The flag exists for nodes the admin brings up with `platformctl bootstrap`,
whose EKs the admin vouches for by running it. Only the admin-gated profile
routes set it (`ek_first_use` on `POST /api/v1/device/profiles`, on
`PUT /api/v1/device/profiles/{id}` and on the admin `create-profile` route). The bootstrap seeder sets it, through the
admin `create-profile` route, on each node it found no EK for (see
[bootstrap architecture](../bootstrap/architecture.md#phase-4--seed)); the
unauthenticated `/api/v1/platform/devices/templates/{id}/create-profile` route never
does. A reseed overwrites a profile with the same ID (the ID is derived from
the hostname), so a node whose EK was already pinned gets `ek_first_use: true`
and no EK again, and pins whichever EK next presents itself: saving a profile
armed for first use, and deleting a profile, removes its first-use key.

A certificate an operator records on the profile, by an edit or an assignment,
ends its first use as the pin does: the flag is cleared. Clearing that
certificate, by an edit, an unassignment or an assignment to another device,
does not set the flag again; the profile then accepts no EK until a certificate
is recorded or an admin arms it with `ek_first_use`.

### Prestaging the EK Certificate

The device profile is the pre-boot record (findable by EK serial / MAC), and
its `ek_cert` field (PEM) is the prestaged certificate the EK-binding gate
verifies against. It can be set through every transport surface:

- **gRPC / Unix**: `DeviceService.CreateProfile` / `UpdateProfile` with
  `DeviceProfile.ek_cert` (PEM). A non-empty value that does not parse as a
  PEM X.509 certificate is rejected with `INVALID_ARGUMENT`.
- **REST**: `POST /api/v1/device/profiles` / `PUT /api/v1/device/profiles/{id}`
  (webservice) and `POST /api/v1/platform/devices/profiles` /
  `PUT /api/v1/platform/devices/profiles/{id}` (daemon REST) accept `ek_cert` in the
  profile JSON body; malformed certificates are rejected with 400.
- **QUIC**: `OpDeviceCreateProfile` (0x38) / `OpDeviceSetProfile` (0x36) carry
  `ek_cert` on the profile wire structs.
- **MCP**: the `profile_create` / `profile_update_by_id` tools accept
  `ek_cert`.
- **CLI**: `platformctl device profile create|update --ek-cert <path|PEM>`
  (plus `--ek-serial`, `--mac`, and `--config-file` for the rest of the
  pre-boot record).
- **In-process**: `ProfileService.AssignToDeviceWithEK` (the vTPM generator
  binds the generated EK certificate automatically) and the bootstrap seeder
  (`DiscoveredNode.EKCert`).

The certificate is public key material (it carries no secrets), so profile
reads echo it back on every transport for operator auditability.

Typical hardware prestage flow: capture the EK certificate from the node's
TPM (or the manufacturer's EK certificate bundle), then:

```bash
platformctl device profile update <profile-id> \
  --ek-serial <ek-cert-serial> \
  --mac 00:25:90:FF:AA:02 \
  --ek-cert /path/to/ek-cert.pem
```

With the certificate prestaged, the EK-bound delivered path
(`POST /api/v1/provisioning/config`) and the remote UKI signing path
(`POST /api/v1/provisioning/sign`) complete for that node with
`RequireEKMatch` enforced.

## Multi-Protocol API

The seven operations exist on REST, gRPC, Unix socket, QUIC (opcode `0xCF`) and
MCP (`provision_*` tools), in the `sdk/go/services/provision` client and, except
for signing, in the `platformctl provision` CLI. The table of operations, who can
reach each router, the delivered and pending answers and the error mapping are in
[api.md](api.md#3-config-delivery--pre-enrollment).

## API Endpoints (REST)

On the webservice, the device-facing endpoints (nonce, config, sign, poll) carry no role guard, because a device has no client certificate at this stage: config and sign authenticate by EAB and by the EK. They are mounted on the ungated router (`registerProvisioningDeviceRoutes`, `pkg/webservice/v1/router/device.go`). The daemon's own REST listener serves the same paths behind its mTLS, when that is enabled. The operator views (list, get, fulfill) are mounted on the admin-gated router and take the `provisioning:read` / `provisioning:write` scopes (`registerProvisioningOperatorRoutes`, same file). Every response body below is the `payload` of the standard envelope (`{code, error, success, payload}`); the envelope and the session body are in [api.md](api.md#33-bodies).

### Get Nonce

```
GET /api/v1/provisioning/config/nonce

Response: { "nonce": "a1b2c3d4..." }
```

### Fetch Config

```
POST /api/v1/provisioning/config

Request:
{
  "ek_serial": "ABC123",
  "mac_address": "52:54:00:12:34:56",
  "ek_cert": "<base64-encoded DER EK certificate>",
  "eab_key_id": "kid-1234",
  "eab_hmac": "<unpadded-base64url-hmac-key>",
  "nonce": "a1b2c3d4..."
}

Response (config found):
{
  "config": { ... },   // Full app.App config
  "status": "ok"
}

Response (pending session; see EAB Credential Binding for when):
{
  "session_id": "3f0c5e0a-6a52-4b0e-9d5c-2f6f0a1b7c11",
  "provision_url": "https://platform.example.com:8443/api/v1/provisioning/sessions/3f0c5e0a-6a52-4b0e-9d5c-2f6f0a1b7c11",
  "poll_interval_seconds": 5
}
```

Both answers are 200; tell them apart by `status` versus `session_id`. The
pending URL is `<BaseURL>/api/v1/provisioning/sessions/<id>`, where `BaseURL`
is `https://<host>[:<port>]` (`ProvisionBaseURL`) or empty. Status codes: `400`
missing field, missing or expired nonce, or undecodable EK certificate; `401`
EAB validation failure; `403` no matching profile, EAB binding or EK binding
failure
(`writeFetchConfigError`, `pkg/provisioning/configdelivery/handler.go`).

`platformctl provision fetch-config` and `provision interactive` send no
`ek_cert` (the CLI request struct has no such field and there is no
`--ek-cert` flag), so against the default `RequireEKMatch` a matched profile
answers 403 to them.

### Fetch Configuration with the IDevID

```
GET /api/v1/device/configuration      (mTLS, IDevID client certificate)

Response:
{
  "serialNumber": "SRV-2024-001",
  "config": { ... }    // the bound profile's config
}
```

An enrolled device needs no EAB credential and no nonce: it presents the IDevID
certificate that `enroll-01` issued, and the request carries no parameter. The
webservice serves the route; the body is bare JSON, without the envelope. Every
answer of the route, refusals included, is sent with `Cache-Control: no-store`.
The machine fetches it after enrollment and before it activates, and the
network-boot initrd fetches with the same request.

The device is the one whose record holds the presented certificate
(`Service.ResolveIDevID`). A name in the certificate that another device also
has, as serial or hostname, changes nothing.

The profile is the one whose EK certificate has the public key of the EK
certificate on the device record (`ProfileService.FindBoundProfile`). Assigning
a profile to a device, the bootstrap seeder and the first-use pin all record
it. An assignment that names another device and brings no certificate clears the
certificate of the device before: from then on neither device gets the
configuration, until the certificate of the new one is recorded. Match rules (serial, MAC, model) bind nothing here, and neither does an EK
serial without its certificate, so these answer `404`: a device record with no
EK certificate, a profile assigned by EK serial or MAC alone, and an
`ek_first_use` profile whose EK is not pinned yet.

When several profiles hold that key, the one the enrollment verified is served:
an enrollment through a PXE binding records its profile on the device. When that
profile is deleted, unassigned or given to another device, the answer is `404`,
whichever other profile holds the key, until the device enrolls again through a
binding. A device
whose enrollment recorded none gets `500` until one profile is left with the
key or the device enrolls again through the binding; the server log names the
profiles.

The provisioning client and the initrd share one fetch (`internal/configfetch`).
It refuses a server URL that is not `https` before it sends anything, follows a
redirect only within the scheme, host and port of that URL, and refuses a
response above 1 MiB. Hosts are compared in their ASCII form (IDNA), the name
the client connects to; a host that has none is refused. The status decides a
refusal as soon as it arrives: the client waits at most one second for the
error text, and a body that is cut off or stays open changes nothing. A configuration whose body is cut off is
a connection failure. `provisioning.Client.FetchConfiguration` returns these as
`ErrConfigurationFetchFailed` (another origin), `ErrInvalidResponse` (too large
or not decodable), `ErrConnectionFailed`, `ErrConfigurationNotBound` (`404`) and
`ErrServerError` (any other refusal).

Status codes: `401` no client certificate, or one the platform CA did not issue;
`403` no device records the certificate as its IDevID, or the device
is `revoked` or `suspended` (the body does not say which); `404` no profile is
bound to the device, or its profile holds no configuration; `500` server fault
(`ConfigurationService`, `pkg/webservice/v1/device/configuration_service.go`).

### Sign Digest (remote Secure Boot resign)

A bare-metal node configured with `secure-boot.resign-mode: remote` (see
[Secure Boot](../firmware/secure-boot.md)) sends its UKI / kernel-module digest
to the control plane to be signed by the CP-KMS Secure Boot **DB** key. The DB
private key never leaves the control plane — only the digest crosses the wire.
The request is authenticated exactly like Fetch Config (EAB + nonce + EK
certificate), and EAB and EK verification are enforced *before* any signing.

```
POST /api/v1/provisioning/sign

Request:
{
  "ek_serial": "ABC123",
  "mac_address": "52:54:00:12:34:56",
  "ek_cert": "<base64-encoded DER EK certificate>",
  "eab_key_id": "kid-1234",
  "eab_hmac": "<unpadded-base64url-hmac-key>",
  "nonce": "a1b2c3d4...",
  "digest": "<base64-encoded digest>",
  "key_ref": "db"
}

Response:
{
  "signature": "<base64-encoded signature>",
  "cert_pem": "<base64-encoded DB certificate PEM>"
}
```

The control plane resolves the device profile, reads the DB key URI from the
profile's `secure-boot.db` block, signs the supplied digest via the platform KMS
(pre-hashed), and returns the signature together with the DB certificate so the
node can embed it in the UKI Authenticode signature and enroll it into the
firmware signature database.

`digest` must be 32, 48 or 64 bytes (SHA-256 / 384 / 512, chosen from the
length, `hashAlgForDigest` in `pkg/api/daemon/remote_db_signer.go`);
`key_ref` defaults to `db`. A body that is not JSON answers `400`. The `503`
check runs next, before the fields are validated.

Status codes: `400` malformed request, expired or missing nonce, empty
digest or undecodable EK certificate (a digest of any other length fails in
the signer and answers `500`), `403` EAB or EK verification failure,
`409` the device profile is not provisioned for remote signing (no profile
matched, `key_ref` other than `db`, secure boot disabled, `resign-mode` not
`remote`, or no DB key URI); the same 409 is returned when the KMS does not
hold the configured DB key, `503` no DB key signer is configured on the
control plane (`writeSignError`, `pkg/provisioning/configdelivery/handler.go`).

### Poll Session

```
GET /api/v1/provisioning/sessions/{sessionID}/poll

Response (pending):
{ "status": "pending" }

Response (fulfilled):
{
  "config": { ... },
  "status": "ok"
}
```

### Fulfill Session (operator action)

```
POST /api/v1/provisioning/sessions/{sessionID}/fulfill

Request (`session_id` is read from the body only when the path has none;
`profile_id` is accepted as a number or a decimal string):
{
  "profile_id": "5"
}

Response:
{ "status": "fulfilled" }
```

Sessions live in the service's memory and expire 30 minutes after creation
(`defaultSessionTTL`, `ServiceParams.SessionTTL`). Poll and fulfill answer
`404` for an unknown session or profile and `400` for an expired or already
fulfilled session or a missing `profile_id` (`writeSessionError`).

Sessions are also listed and inspected via
`GET /api/v1/provisioning/sessions` and
`GET /api/v1/provisioning/sessions/{sessionID}`.

## Session Management CLI

Operators manage pending provisioning sessions with `platformctl provision
session`, which drives the `ConfigDeliveryService` over any SDK transport
(Unix socket by default):

```bash
# List all active provisioning sessions
platformctl provision session list

# Get a session by ID
platformctl provision session get 3f0c5e0a-6a52-4b0e-9d5c-2f6f0a1b7c11

# Link device profile 42 to a pending session (uint64 ID as decimal string)
platformctl provision session fulfill 3f0c5e0a-6a52-4b0e-9d5c-2f6f0a1b7c11 --profile-id 42

# Poll a session once; write the delivered config JSON when fulfilled
platformctl provision session poll 3f0c5e0a-6a52-4b0e-9d5c-2f6f0a1b7c11 --output /tmp/config.json
```

`session poll` prints `{"status": "pending"}` while the session is
unfulfilled; once fulfilled it prints (or writes with `--output`, mode 0600)
the delivered config JSON. In JSON output, uint64 profile IDs serialize as
decimal strings per the repo-wide convention.

The pre-identity flows used on the booting device itself remain
`platformctl provision fetch-config` (EAB + nonce over raw HTTPS) and
`platformctl provision interactive`, which prints the session URL and waits. It
polls a path the platform does not serve, so it does not see the fulfilment. Its
flags and limits are in [cli.md](cli.md#2-platformctl-provision).

## Boot-Time Flow

The `autoinstall.sh` script that `iso create` generates (`pkg/iso/customize.go`)
does not call the config delivery API. It resolves the installer config with
this chain:

```
1. Kernel param platform_config=<base_url>
   → for each local NIC: GET <base>/<mac-dashed>/installer.yaml,
     then <base>?mac=<mac-colons>; first non-empty, non-HTML answer wins

1b. Per-MAC fetch from the platform_debug_sink host

2. Embedded in ISO /media/cdrom/configs/installer.yaml

3. Built-in defaults
```

The disk it installs onto is the one the config names; see
[autoinstall](../installer/autoinstall.md) §1.

The config delivery client commands are run explicitly:
`platformctl bootstrap trust --server-url … --strategy …`, then
`platformctl provision fetch-config --server-url --ek-serial --mac --eab-kid
--eab-hmac --output`, which exits `2` when the server answers pending, then
`platformctl provision interactive` (same flags plus `--timeout`).

## Kernel Command Line Parameters

`iso create` bakes `bootstrap_strategy`, `bootstrap_dns`,
`bootstrap_noise_key` and `bootstrap_spki_pin`, but no code reads them, nor
`platform_server`, `eab_kid` or `eab_hmac`; the client commands above take the
same values as flags. See
[`docs/reference/kernel-cmdline.md`](../reference/kernel-cmdline.md) §2 for
`platform_config` and §3 for the post-bootstrap parameters.
