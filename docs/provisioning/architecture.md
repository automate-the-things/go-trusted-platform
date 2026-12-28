# Zero-Touch Provisioning — Architecture

> **Status: NORMATIVE** · Scope: `pkg/provisioning/`, `pkg/compute/pxe/`, `pkg/ipxe/`, `pkg/installer/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## The problem

A bare machine is racked and powered on. It must end up as a trusted platform
node without anyone logging into it. The obstacle is at the very first step:

**the machine has no identity, and the platform must not trust anything the
machine says about itself.**

Everything downstream — attestation, port authentication, workload admission —
assumes an identity already exists. Provisioning is the one place that assumption
does not hold.

## The shape chosen

Authorise a machine **before** it asks, and give a configuration only to a
machine whose credential was issued for it.

1. An operator creates a **device profile** for the machine and has an **EAB
   credential** issued for that profile.
2. The machine asks for a single-use **nonce**, then presents its TPM
   endorsement key serial, its MAC address and the EAB credential.
3. The platform checks the credential, finds the profile, and requires that the
   credential belongs to it. An endorsement key recorded on the profile must
   match. By default a profile with no endorsement key recorded is refused too.
   The one exception is a profile marked for first use, which bootstrap creates:
   the first key presented is recorded on it
   ([config-delivery.md](config-delivery.md#first-use-of-a-bootstrapped-nodes-ek)).
4. When every check passes, the configuration is returned at once. A valid
   credential with no matching profile is refused.
5. The installer runs. With `resign-mode: remote`, the platform signs the
   Secure Boot digests, so the signing key never reaches the machine.
6. The machine reports completion, and attestation establishes trust
   afterwards.

A **pending session** is the second path. It opens only on a platform whose
config delivery runs without a profile service, or without EAB validation when
no profile matches. The machine then receives nothing until an operator
**fulfils** the session by linking a profile to it.

Throughout, the machine sits in a **provisioning-role network zone** whose flows
carry boot and enrollment traffic only. A machine whose state becomes `failed`
or `quarantined` is moved to the **quarantine** zone.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Accept a valid credential from any machine** | The credential must belong to the profile that matched, and an endorsement key recorded on that profile must match, so a credential issued for one profile does not fetch the config of another. |
| **Identify the machine by a hostname or DMI string it reports** | Profiles are matched on the TPM endorsement key and the MAC address. |
| **Put a Secure Boot signing key on the machine so it can sign its own boot chain** | A machine you have not yet decided to trust would hold a key that signs boot chains. `SignDigest` keeps the key on the platform; the machine sends a digest and receives a signature. |
| **Give a booting machine ordinary network access** | It would be on the network before anything established what it is. The provisioning zone carries boot and enrollment traffic only. |
| **Leave a failed machine connected** | `failed` and `quarantined` both put the port under quarantine flows, and `Retry` is the way back to provisioning. |
| **Trust the install-complete webhook** | It is the machine reporting on itself. It moves the device to `install-complete` or `failed`; attestation is what establishes trust. |

## Component boundaries

| Piece | Package | Owner |
|---|---|---|
| Provisioning client and types | `pkg/provisioning/` | this repo |
| **Pre-enrollment config delivery, nonces, remote signing, sessions** | `pkg/provisioning/configdelivery/` | this repo |
| Bare-metal provisioning service | `pkg/provisioning/baremetal/` | this repo |
| PXE device lifecycle and VLAN transitions | `pkg/compute/pxe/` | this repo |
| iPXE / network boot | `pkg/ipxe/`: [`docs/ipxe/`](../ipxe/) | this repo |
| OS installer, UKI, FIDO2 enrolment | `pkg/installer/`: [`docs/installer/`](../installer/) | this repo |
| ISO build and test | `pkg/iso/` | this repo |
| **BMC (Redfish/IPMI/SOL, vendor quirks)** | `pkg/bmc/` — [`docs/bmc/`](../bmc/) | this repo |
| **Bootstrap** | `pkg/bootstrap/` — [`docs/bootstrap/`](../bootstrap/) | this repo |
| **Device records, profiles, IDevID** | `pkg/device/` — [`docs/device/`](../device/) | this repo, separate feature |
| **EAB credentials** | `pkg/eab/` — [`docs/eab/`](../eab/) | this repo, separate feature |
| **The provisioning and quarantine zones** | `pkg/sdn/` — [`docs/sdn/`](../sdn/) | this repo, separate feature |
| **Certificate issuance** | the stack's CA — [`docs/ca/`](../ca/) | **not this repo** |
| **Signing keys** | the stack's KMS — [`docs/kms/`](../kms/) | **not this repo** |

## Trust boundaries

1. **Unidentified machine → platform.** Crossed by an EAB credential and a
   nonce that is accepted once.
2. **Credential → configuration.** The credential must belong to the matched
   profile. Creating the profile and issuing the credential are the operator's
   authorisation. On the pending-session path the authorisation is
   `FulfillSession`, which needs `provisioning:write`.
3. **Secure Boot signing.** With `resign-mode: remote` the key stays on the
   platform. `pkg/provisioning/configdelivery/sign.go` and
   `pkg/installer/remote_sign_client.go` are the two ends.
4. **Provisioning zone → production zone.** Crossed when the port authenticates
   with the IDevID the machine obtained during provisioning
   ([`docs/sdn/`](../sdn/)).
5. **Install-complete report.** Untrusted. Attestation is what follows.
6. **Booting machine → its profile's config (`GET /api/v1/platform/devices/config`).**
   Unauthenticated by design, because the caller has no credential yet. It is
   reachable only from the isolated provisioning VLAN. Only a
   `surface: provisioning` listener bound inside the provisioning zone serves
   it, and every other listener answers `404`. The zone's flows keep everyone
   else off that address. An EK-bound challenge is planned
   ([engineering.md](engineering.md) §3, *Planned*).

## Data flow — a machine joining

```
machine boots (provisioning zone: enrollment traffic only)
   │
   ├─ GetNonce                      → nonce
   ├─ FetchConfig (EK serial + MAC + EAB credential + nonce)
   │      ├─ credential and profile match  → config delivered
   │      ├─ credential valid, no profile  → refused
   │      └─ pending session (no profile service, or no EAB validation)
   │             operator: FulfillSession(session, profile-id)
   │             machine:  PollSession  → config delivered
   │
   ├─ install (SignDigest for Secure Boot when resign-mode is remote)
   ├─ IDevID enrolment (fingerprint recorded)
   ├─ WebhookComplete (the client certificate must match the
   │                   recorded IDevID fingerprint)
   │
   └─ port authenticates → production zone
                                            → attestation
```

The install-complete webhook is off until `pxe.webhook-enabled` is set. A report
must also carry a signature made with the configured webhook secret. An operator
of the system tenant can report the same outcome with the `WebhookComplete` RPC,
which checks no device certificate.

The IDevID fingerprint can be replaced until the install completes: a new
enrolment while the device is `discovered`, `booting` or `installing` records
the new one. After that it is fixed until `Retry` starts a new attempt and
clears it.

Two situations need an operator's decision to go forward: a **pending** session
needs `FulfillSession`, and a **quarantined** device needs `Retry`.

A state transition that moves the device's VLAN fails closed. When the SDN
flow manager cannot enforce the new VLAN, the transition is not recorded:
the device keeps its earlier state, and the RPC that asked for the
transition (for example `UpdateState`) returns the
enforcement error. A device is never recorded in a state whose zone it is
not in.

PXE device records survive a daemon restart. The daemon builds its
PXE state manager over a device store backed by the deployment datastore
(`pkg/compute/pxe/state_datastore.go`, wired in
`pkg/api/daemon/pxe_device_store.go`). Every registration, state change,
update and unregistration is written to the store before memory publishes
it, so a write that fails changes nothing and the caller gets the error.
Each device is one record, keyed by its ID, holding its MAC and switch port,
lifecycle state, retry count, event history, VLANs, certificate serial and
IDevID fingerprint. On start the manager loads every stored record back as
it was saved, so a machine that was mid-install when the daemon restarted
can still report completion: its install-complete webhook, authenticated
with the IDevID recorded before the restart, is accepted, and one with
another certificate is refused. Without a datastore a daemon with an enabled `pxe:`
section does not start (`ErrPXENoDatastore`).

## What this feature deliberately does not do

- **It does not decide whether a machine belongs.** An operator does, by
  creating the profile and issuing the credential, or by fulfilling a session.
- **It does not issue certificates or hold signing keys.** Both come from the
  stack.
- **It does not establish trust.** It gets a machine to the point where
  attestation can.
- **It does not put the platform's Secure Boot signing key on the machine.** With
  `resign-mode: remote` the machine receives signatures only.
