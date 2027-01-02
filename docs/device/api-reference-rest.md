# Device REST API Reference

> **Status: REFERENCE** · Last verified: 2026-12-27
> The device, profile, template and diskless-boot REST routes, their scopes and bodies.

Base URL: `https://localhost:8443/api/v1`

The daemon REST listener serves the operator routes below behind its scope guard,
with the scope listed for each path ([`docs/daemon/api.md`](../daemon/api.md) §1).

## Device Endpoints

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| POST | `/platform/devices` | `device:write` | Register a new device |
| GET | `/platform/devices/{id}` | `device:read` | Get device by ID |
| PUT | `/platform/devices/{id}` | `device:write` | Update device |
| DELETE | `/platform/devices/{id}` | `device:delete` | Delete device |
| GET | `/platform/devices` | `device:read` | List devices |
| GET | `/platform/devices/count` | `device:read` | Count devices |
| GET | `/platform/devices/serial/{serial}` | `device:read` | Find by serial |
| POST | `/platform/devices/{id}/attest` | `device:write` | Verify submitted quote evidence (see below) |
| POST | `/platform/devices/{id}/attest/challenge` | `device:write` | Issue a single-use nonce for one attestation (see below) |
| POST | `/platform/devices/{id}/attest-cert/record` | `device:write` | Record the device's attestation certificate without re-enrolling (admin; fail-closed on `tcg-cap-verifiedTPMRestricted`; body `{"reissue": bool, "clear_on_refusal": bool}` optional; `409` when a clear loses its compare-and-clear) — [api.md §4.5](api.md#45-recording-the-attestation-certificate-without-re-enrolling) |
| POST | `/platform/devices/{id}/disable` | `device:write` | Block the device's switch port and record it `suspended` (admin; body `{"reason": "<text>"}` optional, at most 256 bytes; `409` when nothing can enforce it) — [api.md §4.7](api.md#47-operator-disable-and-enable) |
| POST | `/platform/devices/{id}/enable` | `device:write` | Re-admit a `suspended` device to the quarantine zone and request re-attestation (admin; no body; `409` when the device is not suspended) — [api.md §4.7](api.md#47-operator-disable-and-enable) |

Every operator route on this page takes the scope in its table, which is the
scope its gRPC twin takes: behind the platform-token middleware it is required
on top of the admin role gate, and a token without it gets `403`. The legacy JWT
handler carries no scopes, so there the role gate alone applies
([api.md §7](api.md#7-authorization)).

### POST `/platform/devices/{id}/attest/challenge`

No body. The payload is `{"challenge_id": "<id>", "nonce": "<base64>",
"expires_at": "<time>"}`: a 32-byte nonce for this device, valid for five
minutes and for one use.

### POST `/platform/devices/{id}/attest`

Request:

```json
{"evidence": "<base64 JSON DeviceQuoteEvidence>", "challenge_id": "<id>"}
```

`challenge_id` names the challenge whose nonce the quote carries. A challenge
that is unknown, expired, already used or issued for another device is `409`.

where the decoded evidence is
`{"quote": "<base64 TPMS_ATTEST>", "signature": "<base64>", "nonce": "<base64>", "pcrs": {"0": "<base64>"}}`.
The same document is carried by gRPC, Unix, QUIC and MCP, so the shape does
not fork per transport.

Response payload — the verdict, reporting each check rather than a single flag:

```json
{
  "device_id": "12345",
  "serial": "SN-12345",
  "verified": false,
  "signature_valid": false,
  "nonce_valid": true,
  "pcrs_valid": false,
  "ak_certificate_verified": true,
  "attestation_status": "failed",
  "message": "RSA signature verification failed",
  "attested_at": "2026-09-05T19:31:33Z",
  "pcr_baseline_source": "tofu",
  "pcr_baseline_captured": false
}
```

A quote that fails verification is `200` with `verified: false` — the caller
asked whether the device attests and "no" is a successful answer. An error
status means the request could not be evaluated: an unknown device is `404`, and
evidence that is not JSON or lacks `quote`, `signature`, `nonce` or `pcrs` is
`400` (`INVALID_ARGUMENT` on gRPC). `model` is present when the device has one,
and `pcr_baseline_recorded_at` when the profile has a baseline. The two
attestation routes exist only where the daemon has a verifier, so without one
they answer an error, never a pass.

## Diskless Boot Endpoints

Machine-facing: a diskless node's platformd calls them during startup. gRPC and
QUIC serve the same two calls; Unix and MCP refuse them, because a proof needs
a TLS connection to be bound to. Request/response shapes, refusal rules and status
codes: [api.md §4.6](api.md#46-diskless-boot-delivery).

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/device/boot/certificate` | IDevID key proof over the connection (no client certificate) | The IDevID chain recorded at enrollment; body `{"identity": "<name>", "signature": "<base64>"}`. Every unproven request gets one identical 403 |
| POST | `/device/boot` | mTLS (IDevID) | Attested, channel-bound delivery of the node's IDevID chain, IAK certificate, CA bundle and profile; body `{"evidence": "<base64 DeviceQuoteEvidence>"}` |

## Enrolled Device Endpoints

Machine-facing. The device serial comes from the verified IDevID client
certificate, never from the body, and no scope applies. These three answer
plain JSON without the envelope.

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/device/profile` | mTLS (IDevID) | The device's own network profile: `serialNumber`, `admittedNetwork`, `provisioningNetwork`, `acls`, `rateLimit`; `404` when no profile matches |
| POST | `/device/activate` | mTLS (IDevID) | Apply the admission policy to the device's port. Answers `{"status", "vlan", "transitionedAt"}` with `status` `activated` or `quarantined`; failures are in [architecture.md §4.4](architecture.md#44-activation-identity-becomes-network-access) |
| POST | `/device/heartbeat` | mTLS (IDevID) | Record liveness; the body is ignored. Answers `{"device_id", "serial", "received_at"}`, with `device_id` a JSON number; `404` for an unregistered device |

`GET /api/v1/platform/devices/config` hands a booting machine its configuration as YAML,
by `mac` or `serial`. It has no authentication and is served only by a listener
whose `surface` is `provisioning`; every other listener answers `404`
([architecture.md §4.2](architecture.md#42-boot-the-machine-asks-who-it-is)).

## Profile Endpoints

Profiles live under the singular `/device/` prefix and device records under
the plural `/platform/devices/`; no path is served under both
([api.md §3.1](api.md#31-one-name-per-resource)).

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| POST | `/device/profiles` | `device:write` | Create profile |
| GET | `/device/profiles/{id}` | `device:read` | Get profile by ID |
| PUT | `/device/profiles/{id}` | `device:write` | Update profile |
| DELETE | `/device/profiles/{id}` | `device:delete` | Delete profile |
| GET | `/device/profiles` | `device:read` | List profiles |
| GET | `/device/profiles/count` | `device:read` | Count profiles |
| POST | `/device/profiles/match` | `device:read` | Find matching profile |
| GET | `/device/profiles/mac/{mac}` | `device:read` | Find by MAC address |
| GET | `/device/profiles/serial/{serial}` | `device:read` | Find by serial |
| GET | `/device/profiles/find-config` | `device:read` | Find the config for a device (EK serial / MAC) |
| POST | `/device/activate-json` | `device:write` | Report the VLAN a device would be admitted to (JSON body, [below](#check-a-devices-admission)) |
| POST | `/device/profiles/{id}/assign` | `device:write` | Bind profile to a device identity (EK serial / MAC), optionally prestaging the EK certificate |
| POST | `/device/profiles/{id}/unassign` | `device:write` | Clear a profile's device binding |

## Template Endpoints

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/device/templates` | `device:read` | List templates |
| GET | `/device/templates/{id}` | `device:read` | Get template by ID |
| GET | `/device/templates/name/{name}` | `device:read` | Find template by name |
| PUT | `/device/templates/{id}` | `device:write` | Update template |
| DELETE | `/device/templates/{id}` | `device:delete` | Delete template |
| POST | `/device/templates` | `device:write` | Create a device template (singular path only — the plural `POST` is the bootstrap seeder's, [api.md §4.1](api.md#41-post-apiv1devicestemplates-belongs-to-the-bootstrap-seeder)) |
| POST | `/device/templates/{id}/create-profile` | `device:write` | Build and save a profile from a stored template |

Every route here and under [Profile Endpoints](#profile-endpoints) acts in the
caller's tenant: a list and its total hold the caller's records only, and
another tenant's id is answered with `404` like one that is not stored. The
bootstrap seeder's two plural routes, `POST /platform/devices/templates` and
`POST /platform/devices/templates/{id}/create-profile`, take an administrator
(`401` without a credential, `403` without the role) and act in the caller's
tenant as well.

No reply holds a template's BMC settings. The `PUT` body has no field for them
and replaces the template, so it clears stored ones
([api.md §4](api.md#4-device-templates)).

### POST `/device/templates`

```json
{
  "tenant_id": "acme",
  "name": "edge",
  "role": "load-balancer",
  "config": "aG9zdG5hbWU6IGVkZ2UtMDEK",
  "match_rules": {"mac_prefix": "00:25:90"}
}
```

`config` is bytes, so it travels as **base64** in both directions. `name` is
required; an omitted id is assigned by the server. The reply is `201` with the
stored template in the `{code, success, payload}` envelope, `payload.id` a
JSON string. Behind the platform-token middleware the route requires
`device:write`, as `CreateTemplate` does on gRPC, QUIC and MCP; a token without
it gets `403` ([api.md §7](api.md#7-authorization)).

### POST `/device/templates/{id}/create-profile`

```json
{"overrides": {"name": "edge-01", "ek_serial": "1234567890"}}
```

`overrides` is a full profile request
([api.md §3](api.md)); the template id comes from the path. An empty body
means no overrides; a body that does not decode is `400`
(`ErrInvalidRequestBody`) and nothing is stored. An `overrides.id` that another
tenant's profile has is `409` and leaves that profile as it is. The reply is
`201` with the saved profile in the envelope.

The Go SDK reaches both routes as `DeviceService/CreateTemplate` and
`DeviceService/CreateProfileFromTemplate` through the REST adapter
(`sdk/go/transport/rest/device_template.go`), which renders the pb messages
in this shape and refuses the fields it has no place for
([api.md §4](api.md#4-device-templates)).

It reaches `GET`, `PUT` and `DELETE /device/templates/{id}` and
`GET /device/templates` as `DeviceService/GetTemplate`, `UpdateTemplate`,
`DeleteTemplate` and `ListTemplates`. Get and update answer the
template in the envelope; delete answers `204`; the list takes `page` and `page_size` query
parameters and answers the payload `{"templates": [...], "pagination": {page, page_size,
total, total_pages, has_more}}`.

## Device Operations

The operations below answer in the envelope `{code, error, success, payload}`;
the examples show the `payload`. Every `id` in a response is a **JSON string**,
because an id can exceed what a JavaScript number holds exactly. A request may
send an id as a string or a number ([api.md §3.4](api.md#34-uint64-ids-on-the-wire)).

### Register Device

```http
POST /api/v1/platform/devices
Content-Type: application/json

{
  "serial": "SRV-2024-001",
  "model": "TrustedServer-v2",
  "ek_cert": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
  "attest_pub": "<hex TPMT_PUBLIC>",
  "attest_cert": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
  "signing_pub": "<hex TPMT_PUBLIC>",
  "hash_algo_id": 11
}
```

`attest_pub` and `signing_pub` are the TPM public areas of the attestation key
and the IDevID key, in hex, as enrollment records them. They are stored as
sent; recording an attestation certificate later refuses an `attest_pub` that
does not parse.

`attest_cert` is the PEM IAK/AK certificate the platform CA issued at
enrollment; enrollment records it automatically
([api.md §4.4](api.md)), and it is the only trust anchor
`POST /platform/devices/{id}/attest` accepts.

Response `201 Created`, the stored device:
```json
{
  "id": "1234567890",
  "serial": "SRV-2024-001",
  "model": "TrustedServer-v2",
  "hash_algo_id": 11
}
```

A serial that another device already has is `409`.

A device carries these fields; an empty one is left out: `id`, `serial`,
`model`, `ek_cert`, `attest_pub`, `attest_cert`, `signing_pub`, `event_log`
(base64), `hash_algo_id`, `switch_name`, `switch_port`, `state`, `created_at`,
`updated_at`, `last_heartbeat_at`, `last_heartbeat_addr`.

### Get Device

```http
GET /api/v1/platform/devices/1234567890
```

Response `200 OK`: the device, with the fields listed above.

### Update Device

```http
PUT /api/v1/platform/devices/1234567890
Content-Type: application/json

{
  "model": "TrustedServer-v3"
}
```

The id comes from the path. A field left out keeps its stored value
([api.md §3.3](api.md#33-partial-versus-full-update)). Response `200 OK`: the
updated device.

### Delete Device

```http
DELETE /api/v1/platform/devices/1234567890
```

Response `204 No Content`

### List Devices

```http
GET /api/v1/platform/devices?page=1&page_size=10&sort_order=asc
```

Query Parameters:
| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | int | 1 | Page number |
| page_size | int | 25 | Items per page, at most 100 |
| sort_order | string | asc | `desc` or `descending` reverses the order; any other value is ascending |

Response `200 OK`:
```json
{
  "devices": [
    {"id": "1234567890", "serial": "SRV-2024-001", "model": "TrustedServer-v2"},
    {"id": "1234567891", "serial": "SRV-2024-002", "model": "TrustedServer-v2"}
  ],
  "pagination": {
    "page": 1,
    "page_size": 10,
    "total": 50,
    "total_pages": 5,
    "has_more": true
  }
}
```

`GET /api/v1/platform/devices/count` answers `{"count": 50}`.

### Find by Serial

```http
GET /api/v1/platform/devices/serial/SRV-2024-001
```

Response `200 OK`: the device with exactly that serial, or `404`.

## Profile Operations

### Create Profile

```http
POST /api/v1/device/profiles
Content-Type: application/json

{
  "name": "IoT Sensor Profile",
  "model": "IoT-Sensor-v1",
  "role": "iot",
  "match_rules": {
    "mac_prefix": "52:54:00",
    "serial_prefix": "IOT-"
  },
  "networks": {
    "provisioning": {
      "vlan": 998,
      "auth_method": "none",
      "dhcp_pool": {
        "network": "192.0.2.0/24",
        "range_start": "192.0.2.100",
        "range_end": "192.0.2.200",
        "lease_time": 3600
      },
      "gateway": "192.0.2.1",
      "dns": ["192.0.2.1"]
    },
    "admitted": {
      "vlan": 100,
      "auth_method": "802.1x",
      "gateway": "198.51.100.1",
      "dns": ["198.51.100.1"]
    },
    "quarantine": {
      "vlan": 666,
      "auth_method": "none",
      "gateway": "203.0.113.1"
    }
  },
  "enrollment_network": "provisioning",
  "post_enrollment_network": "admitted",
  "failure_network": "quarantine"
}
```

`networks` is keyed by names you choose, and the three selectors name the key
used in each phase. A selector left out takes the value shown
([api.md §3.5](api.md#35-profile-networks-one-open-keyed-map-plus-three-selectors)).
Two networks of one profile that share a VLAN are refused with `400`.

Response `201 Created`: the stored profile, with its `id`.

Profile create and update also accept the pre-boot record fields used by
EK-bound config delivery and remote UKI signing:

```json
{
  "ek_serial": "1234567890",
  "ek_cert": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
  "mac_address": "00:25:90:FF:AA:02",
  "config": {"hostname": "node-02"},
  "assigned": false,
  "assigned_at": "2026-08-01T09:00:00Z"
}
```

`ek_cert` prestages the PEM-encoded hardware EK certificate; a non-empty
value that does not parse as a PEM X.509 certificate is rejected with
`400 Bad Request`. The certificate is public key material, so profile
reads echo it back for operator auditability. See
[config delivery](../provisioning/config-delivery.md) for the EK-binding
contract.

Both routes also accept `tls_server_name`: the certificate name the
attestation collector verifies a node of this profile against when it dials
it for a quote (e.g. `compute.example.internal`); omitted means the
device's own FQDN. On `PUT` an omitted or `null` `tls_server_name` keeps the
stored value, and an explicit `"tls_server_name": ""` clears it. The operator
path is `platformctl device profile update <id> --tls-server-name <name>` (or
`--clear-tls-server-name`).

The remaining fields are `zone`, `event_log` (base64), `platformd_config`
(`config_type`, `reference`, `config_name`, `config_path`, `version`),
`ek_first_use`, `dice_device_id`, `device_class` and `golden_fw_hash`.

`match_rules` takes `mac_prefix`, `serial_prefix`, `model`, `model_pattern`
(exact model), `serial_pattern` (serial prefix), `manufacturer_match`,
`tpm_vendor` and `custom_attributes`. The last three are stored, but no lookup
evaluates them. A network also takes `static_ip`, `subnet`, `dns_servers`,
`dhcp`, `zone` and `acls` (`priority`, `protocol`, `src_ip`, `dst_ip`,
`src_port`, `dst_port`, `action`).

### Get Profile

```http
GET /api/v1/device/profiles/1
```

Response `200 OK`:
```json
{
  "id": "1",
  "tenant_id": "acme",
  "name": "IoT Sensor Profile",
  "model": "IoT-Sensor-v1",
  "role": "iot",
  "networks": {
    "provisioning": {"vlan": 998, "auth_method": "none", "dhcp": false},
    "admitted": {"vlan": 100, "auth_method": "802.1x", "dhcp": false},
    "quarantine": {"vlan": 666, "auth_method": "none", "dhcp": false}
  },
  "enrollment_network": "provisioning",
  "post_enrollment_network": "admitted",
  "failure_network": "quarantine",
  "match_rules": {
    "mac_prefix": "52:54:00",
    "serial_prefix": "IOT-"
  },
  "pcr_baseline": {
    "values": {"0": "a1b2...", "7": "c3d4..."},
    "source": "tofu",
    "recorded_at": "2026-09-01T12:00:00Z",
    "recorded_from_device_id": "9007199254740993"
  },
  "assigned": false,
  "assigned_at": "0001-01-01T00:00:00Z",
  "tls_server_name": "compute.example.internal"
}
```

`pcr_baseline` is present once a baseline is recorded and is read-only: the
request body has no such field
([api.md §3.6](api.md#36-the-profiles-pcr-baseline-is-read-only)).
`tenant_id` is the tenant the profile belongs to. It is present when set and
read-only: a request body that names a tenant has it ignored. A profile created
from a template belongs to the caller's tenant.
`tls_server_name` is present when set. `assigned_at` is
`0001-01-01T00:00:00Z` until the profile is assigned.

### Update Profile

```http
PUT /api/v1/device/profiles/1
Content-Type: application/json

{
  "name": "IoT Sensor Profile v2",
  "model": "IoT-Sensor-v2",
  "role": "iot"
}
```

The id comes from the path. **This is a full replace**: apart from the fields
[api.md §3.3](api.md#33-partial-versus-full-update) lists as kept, a field left
out is cleared, so the body above removes the networks and match rules. Read the
profile, change it and send it back. Response `200 OK`: the updated profile.

### Delete Profile

```http
DELETE /api/v1/device/profiles/1
```

Response `204 No Content`

### List Profiles

```http
GET /api/v1/device/profiles?page=1&page_size=10
```

It takes the query parameters of [List Devices](#list-devices).

Response `200 OK`:
```json
{
  "profiles": [
    {"id": "1", "name": "IoT Sensor Profile", "role": "iot", "assigned": false},
    {"id": "2", "name": "Server Profile", "role": "server", "assigned": false}
  ],
  "pagination": {
    "page": 1,
    "page_size": 10,
    "total": 2,
    "total_pages": 1,
    "has_more": false
  }
}
```

### Find Matching Profile

```http
POST /api/v1/device/profiles/match
Content-Type: application/json

{
  "mac_address": "52:54:00:aa:bb:cc",
  "serial": "IOT-001",
  "model": "IoT-Sensor-v1"
}
```

Each field is optional. A profile matches when any one of its rules fits a value
given. Response `200 OK`: the first matching profile; `404` when none matches.

### Find by MAC Address

```http
GET /api/v1/device/profiles/mac/52:54:00:aa:bb:cc
```

Response `200 OK`: a profile whose `mac_prefix` rule covers the address. The
profile's own `mac_address` is not consulted; `find-config` does that.

### Find by Serial

```http
GET /api/v1/device/profiles/serial/IOT-001
```

Response `200 OK`: a profile whose `serial_prefix` rule covers the serial.

### Find the Config for a Device

```http
GET /api/v1/device/profiles/find-config?ek_serial=1234567890&mac=00:25:90:ff:aa:02
```

At least one parameter is required. The lookup tries the EK serial, then the
exact MAC address, then the MAC prefix rules. Response `200 OK`: the profile;
`404` when none fits.

### Assign Profile to Device

Binds a profile to a specific device identity and marks it assigned. At
least one of `device_id`, `ek_serial` or `mac_address` is required. With
`device_id` (a registered device; JSON string or number) the
server derives `ek_serial` from the device's stored EK certificate and
prestages that certificate; explicit values win over derived ones, a device
with no EK certificate and no explicit identity is `400`, an unknown device
is `404`. `ek_cert` optionally prestages the device's PEM-encoded TPM
EK certificate, from a virtual or a hardware TPM; it must parse as a PEM X.509
certificate. An empty `ek_cert` leaves any previously prestaged certificate
untouched.

```http
POST /api/v1/device/profiles/1/assign
Content-Type: application/json

{"device_id": "970392025956353"}
```

```http
POST /api/v1/device/profiles/1/assign
Content-Type: application/json

{
  "ek_serial": "1234567890",
  "mac_address": "00:25:90:ff:aa:02",
  "ek_cert": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
}
```

The path names the profile. A `profile_id` in the body is accepted as a JSON
string or number and is not read.

Response `200 OK`: the updated profile (with `assigned: true`,
`assigned_at`, and the bound identity fields).

### Unassign Profile from Device

Clears the profile's device binding: the EK serial, MAC address,
prestaged EK certificate, DICE device id and assignment state are all reset.

```http
POST /api/v1/device/profiles/1/unassign
```

Response `200 OK`: the updated profile (with `assigned: false` and the
identity fields cleared).

### Check a Device's Admission

```http
POST /api/v1/device/activate-json
Content-Type: application/json

{"serial": "SRV-2024-001", "mac_address": "00:25:90:ff:aa:02"}
```

`serial` is required and must name a registered device. The profile is found by
the match rules, from the address, the serial and the device's model. Response
`200 OK`: `{"status": "activated", "vlan": 100, "transitioned_at": "<time>"}`,
where `vlan` is that of the profile's post-enrollment network, or `0` when it
has none. **Despite its name the call changes nothing**: no state, port or
switch moves. A `revoked` or `suspended` device is `409`.

## Error Responses

Errors use the platform response envelope:

```json
{
  "code": 404,
  "error": "<service error text>",
  "success": false,
  "payload": null
}
```

The device, profile and template routes answer `400` for a body that does not
decode, an invalid id or a profile whose networks share a VLAN, `409` for a duplicate serial, `404`
when the device or profile is not found, and `500` otherwise.
