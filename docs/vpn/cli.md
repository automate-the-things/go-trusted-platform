# Remote-Access VPN — CLI

> **Status: NORMATIVE** · Scope: `platformctl vpn` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> `gatewayd` does not open the admission listener the client verbs call, so
> `connect`, `renew` and `disconnect` have no gateway to talk to on a deployed
> gateway ([engineering.md](engineering.md) §1). The operator verbs work
> against any node with a VPN control plane.
> Feature folder: [architecture.md](architecture.md) · [engineering.md](engineering.md) ·
> cli (this file) · [api.md](api.md) · [user.md](user.md).

`platformctl` is both the operator CLI and the **client agent**: the same binary
that enrolls a device, produces its TPM quote and posture report, signs with the
person's FIDO2 authenticator, and brings up the data plane. The operator verbs
take the platform-wide connection flags (`--config`, `--context`, `--transport`,
`--server`); every verb takes `--output table|json|yaml`.

## `platformctl vpn` — operator verbs

Each verb is one `VPNService` RPC ([api.md](api.md) §1) and needs its scope.

| Verb | RPC | Scope |
|---|---|---|
| `peer enrol <device-id>` | `EnrolPeer` | `vpn:write` |
| `peer list` | `ListPeers` | `vpn:read` |
| `peer revoke <device-id>` | `RevokePeer` | `vpn:write` |
| `status` | `GetStatus` | `vpn:read` |
| `posture-policy list` | `ListPosturePolicies` | `vpn:admin` |
| `posture-policy get <name>` | `GetPosturePolicy` | `vpn:admin` |
| `posture-policy set <name>` | `SetPosturePolicy` | `vpn:admin` |
| `posture-policy delete <name>` | `DeletePosturePolicy` | `vpn:admin` |

| Verb | Flag | Type | Default | Meaning | Example |
|---|---|---|---|---|---|
| `peer enrol` | `--tenant` | string | required | Tenant the device belongs to | `--tenant acme` |
| `peer enrol` | `--zone` | string, repeatable | every allowed zone | Zone the peer may reach | `--zone management` |
| `peer list` | `--tenant` | string | empty | Tenant whose peers are listed | `--tenant acme` |
| `peer revoke` | `--tenant` | string | required | Tenant the device belongs to | `--tenant acme` |
| `status` | `--gateway` | string | every gateway | Show only this gateway | `--gateway edge-01` |
| `posture-policy list` | `--tenant` | string | empty | Tenant whose policies are listed | `--tenant acme` |
| `posture-policy get` | `--tenant` | string | required | Tenant that owns the policy | `--tenant acme` |
| `posture-policy set` | `--tenant` | string | required | Tenant that owns the policy | `--tenant acme` |
| `posture-policy set` | `--file` | path | required | Rego module in package `vpn.posture` | `--file vpn_posture.rego` |
| `posture-policy delete` | `--tenant` | string | required | Tenant that owns the policy | `--tenant acme` |

Without `--tenant`, `peer list` and `posture-policy list` list the caller's own
tenant over REST and are refused over every other transport; no verb lists all
tenants ([api.md](api.md) §1).

The default `--output table` prints one table per verb. `status` has a
`REJECTED PEERS` column naming each peer the gateway refused from its
enrolment set, as `tenant/device: reason`. `posture-policy get` and `set` show
the policy's name and update time; the Rego module is printed only with
`--output yaml|json`, which print the API messages ([api.md](api.md) §2).
`revoke` and `delete` print what they removed. Every verb exits 0 on success and non-zero
with the service's error on failure: an unknown peer or policy, a module that
does not compile, or a node without a VPN control plane (which refuses every
verb rather than printing an empty list).

`peer enrol` on an enrolled device replaces its zones and keeps its first
enrolment time. Enrolment and policy changes reach the gateways on their next
desired-config pull. A gateway applies a tenant's policy only when its name is
the gateway's `management_vpn.posture-policy` (default `vpn_posture`); a tenant
without one gets the gateway's default policy.

Examples:

```sh
platformctl vpn peer enrol laptop-1 --tenant acme --zone management
platformctl vpn peer list --tenant acme --output json
platformctl vpn posture-policy set vpn_posture --tenant acme --file vpn_posture.rego
platformctl vpn status --gateway edge-01
platformctl vpn peer revoke laptop-1 --tenant acme
```

## `platformctl vpn` — client-agent verbs

| Verb | Purpose | Exit |
|---|---|---|
| `connect` | Run the admission (identity → quote → posture → factor → lease) and bring the data plane up | 0; 4 refused (reason class printed); 5 posture violation (rules listed) |
| `disconnect` | Revoke the lease and tear the data plane down | 0; 4 the gateway refused the revocation; 6 not connected |
| `lease` | Print the lease id, gateway, address, zones, data plane, interface, expiry and next re-attestation | 0; 6 not connected |
| `posture` | Print the posture report the agent would send: Secure Boot, IMA and disk-encryption state, agent version, OS and kernel releases, collection time. `-o json` prints the report as the gateway's policy receives it | 0; 1 the report could not be collected |
| `renew` | Renew the lease now with a fresh quote, posture report and, when `connect` presented one, person factor; print the renewed lease | 0; 4 refused; 5 posture violation; 6 not connected |

| Verb | Flag | Type | Default | Meaning | Example |
|---|---|---|---|---|---|
| `connect` | `--gateway` | string | required | Admission listener of the gateway, `host:port` | `--gateway gw.example.com:4433` |
| `connect` | `--tenant` | string | required | Tenant the device is enrolled in | `--tenant acme` |
| `connect` | `--device-id` | string | required | Id the device is enrolled under with `peer enrol` | `--device-id laptop-1` |
| `connect` | `--data-plane` | string | the first plane the gateway offers that can come up here | `wireguard` or `masque`; `masque` needs `--foreground` | `--data-plane wireguard` |
| `connect` | `--factor` | string | none | Person factor to present: `fido2`; `piv` is recognized but has no signer and exits 1 | `--factor fido2` |
| `connect` | `--zones` | strings, comma-separated | every zone the peer may reach | Zones to request | `--zones management` |
| `connect` | `--foreground` | bool | `false` | Stay running and renew the lease until interrupted | `--foreground` |
| `connect`, `renew` | `--fido2-rp-id` | string | none; required for fido2 | WebAuthn relying party the credential is registered under | `--fido2-rp-id auth.example.com` |
| `connect`, `renew` | `--fido2-credential-id` | string | a discoverable credential | Credential to assert with, unpadded base64url | `--fido2-credential-id q83vEjRWeJA` |
| `connect`, `disconnect`, `renew` | `--ca-file` | path | the system roots | PEM roots the gateway's certificate chains to | `--ca-file gw-roots.pem` |
| `connect`, `disconnect`, `renew` | `--idevid-cert` | path | the certificate in the TPM | This device's IDevID certificate chain | `--idevid-cert idevid.pem` |

`lease` and `posture` have no flags of their own.

Every other failure exits 1: an unreadable `--ca-file`, a gateway that cannot
be reached or whose certificate does not chain to the roots, an unknown
`--factor` or one this host has no signer for (`piv` has none; `fido2`
needs `--fido2-rp-id`), a bad `--fido2-*` flag, no FIDO2 authenticator
attached or no touch, a host without a TPM device identity, or a data plane that cannot come
up (the lease is then revoked). A 503 from the gateway (`unavailable: …`) is a
refusal and exits 4.

`--factor fido2` signs the gateway's session nonce with the FIDO2 security key
attached to this host: a WebAuthn assertion under the relying party
`--fido2-rp-id` (the RP ID the key's credential was registered under), with
the credential `--fido2-credential-id` (unpadded base64url; omitted, the key
picks a discoverable credential for the RP). The key asks for a touch, not a
PIN, so a key that requires its PIN to assert cannot be used. `renew` of a
lease admitted with fido2 needs the same `--fido2-*` flags, and the key is
touched again. A bad flag exits 1 before the gateway is dialled.

`connect` brings up the data plane the lease names, and needs root (or
`CAP_NET_ADMIN`) to do it:

| Data plane | Interface | Lives | Builds |
|---|---|---|---|
| `wireguard` | `vpn-wg0`, a kernel WireGuard link keyed with a fresh key per admission, the gateway its only peer | Until `disconnect`, a renewal refusal or the lease's end removes it; it outlives the command | Every build but FIPS |
| `masque` | `vpn-masque0`, a TUN carrying a MASQUE CONNECT-IP session (RFC 9484) over HTTP/3 to the lease's template, authenticated with the device certificate | Only as long as the command, so it needs `--foreground`; `--data-plane masque` without it exits 1 before the TPM is opened | Every build |

Without `--data-plane`, `connect` takes the first plane the gateway offers that
it can bring up here: without `--foreground` that is never `masque`, and in a
FIPS build never `wireguard`. Both planes address the interface with the lease
address and route the lease's routes through it. A MASQUE session the gateway
refuses exits 1 with its HTTP status; one whose assigned address is not the
lease's exits 1. If the gateway ends a MASQUE session (an operator revoke, for
one), the TUN closes and `connect --foreground` keeps renewing a lease with no
tunnel until the renewal is refused; it does not reconnect.

A renewal refusal either ends the lease or leaves it standing. It leaves it
standing when the renewal window has not opened yet (`renewal-not-open`), the
gateway no longer knows the nonce (`nonce-unknown`), or the gateway answers 503;
`renew` still exits 4 and the data plane stays up. One 503 is different: with
`unavailable: posture policy` the gateway has already revoked the lease, so the
tunnel carries no traffic and the next `renew` ends it here too. Every other
refusal (a
posture violation, a failed attestation, an unenrolled peer, an expired lease)
ends it: the data plane comes down, the local lease is forgotten, and the verb
exits with the refusal's code.

`connect --foreground` stays running after it connects and keeps the lease
alive. At the lease's renewal time it renews, as `renew` does, with a fresh
quote and posture report, then waits for the renewed lease's renewal time. A
refusal that ends the lease exits with its code (4, or 5 for a posture
violation) with the data plane down. A renewal that fails any other way is
retried every 30 seconds until the lease expires; a lease that expires
unrenewed comes down and the command exits with the last failure's code
(1 when the gateway could not be reached). SIGINT or SIGTERM disconnects, as
`disconnect` does, and exits 0. Without `--foreground` the lease lasts until it
expires, `renew` renews it, or `disconnect` revokes it.

The device identity is this host's TPM, opened from the `tpm` section of the
platform configuration (`/etc/trusted-platform/config.yaml`, then
`/etc/trusted-platform/platformd.yaml`), the same TPM and key names platformd
uses. The IDevID key signs the mTLS handshake; the attestation key quotes the
PCRs over the gateway's nonce, and the quote carries the IDevID certificate. A
host has no device identity, and the verb exits 1, when neither file exists or
has a `tpm` section, the TPM does not open, the `tpm.idevid` section is missing,
or no IDevID certificate is found. The certificate is read from the TPM's NV
index only when `tpm.idevid.cert-handle` holds it, which platformd does not
write; pass the chain with `--idevid-cert`, exported with
`platformctl tpm idevid certificate -o json` (its `certificate_pem`).

`disconnect` forgets the local lease and brings the data plane down even when
the gateway cannot be reached or refuses, or the TPM cannot be opened (the
lease is then not revoked); it still exits non-zero so the
failure is visible, and the gateway lets the lease expire. A MASQUE tunnel is
held by the `connect --foreground` process: interrupting that process brings it
down; `disconnect` from another shell revokes the lease, and the gateway's end
of the session closes that process's TUN. `lease` reads local
state only (`/run/platformctl/vpn.json`) and contacts no gateway. `posture`
collects the report on this host and contacts no gateway and no TPM.

`connect` on a host that already holds a lease exits 1: `disconnect` first.

The client's own lease view is `lease`, because `status` is the operator verb
above.

`connect`, `renew` and `disconnect` call the gateway's admission listener
(`--gateway` is its `management_vpn.listener` address): the challenge, admit,
renew and disconnect routes of [api.md](api.md) §5, over mTLS with the device's
IDevID certificate. A refusal exits 4 and a posture violation 5. Exit 6 is
decided locally: this host holds no lease. `renew` of a lease the gateway no
longer has exits 4; `disconnect` of one counts as revoked and exits 0.

Examples:

```sh
platformctl tpm idevid certificate -o json | jq -r .certificate_pem > idevid.pem
platformctl vpn connect --gateway gw.example.com:4433 --tenant acme --device-id laptop-1 --idevid-cert idevid.pem --factor fido2 --fido2-rp-id auth.example.com
platformctl vpn connect --gateway gw.example.com:4433 --tenant acme --device-id laptop-1 --idevid-cert idevid.pem --ca-file gw-roots.pem --zones management
platformctl vpn connect --gateway gw.example.com:4433 --tenant acme --device-id laptop-1 --idevid-cert idevid.pem --foreground
platformctl vpn connect --gateway gw.example.com:4433 --tenant acme --device-id laptop-1 --idevid-cert idevid.pem --data-plane masque --foreground
platformctl vpn lease -o json
platformctl vpn posture -o json
platformctl vpn renew --idevid-cert idevid.pem
platformctl vpn disconnect --idevid-cert idevid.pem
```

Prerequisites for the client verbs: the machine has a TPM device identity
(IDevID), the device is enrolled as a VPN peer (`platformctl vpn peer enrol`),
the person has a registered FIDO2 credential when the gateway requires a person
factor, and the agent runs with the privilege to configure a network interface
for the chosen data plane.

The client verbs talk to the gateway's admission listener, not to platformd, so
the connection flags do not apply to them. The operator verbs need a server:
the enrolment set and the policies are control-plane objects.
