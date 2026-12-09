# P2P network — Account to provisioned device

> **Status: NORMATIVE** · Scope: row `device-claims` (*proposed*, `future`) and the device flow in every mode · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Design only. See [ownership.md](ownership.md) for the seams.

---

## 1. The flow

1. An administrator has an account ([admission.md](admission.md) §1).
2. They pre-register devices with the existing templates and profiles
   ([device](../device/architecture.md), [provisioning](../provisioning/architecture.md)).
   go-xkms appends a **claim** for each ([§3](#3-the-claim)).
3. The device gets its **tenant binding**: it boots that tenant's signed image,
   or it is given an enrolment code ([§2](#2-the-binding)).
4. At first contact the device reaches a gateway on the anycast address and
   names its tenant. The gateway reads the tenant's `cell-location` record and
   routes the device to the cell.
5. The device enrols by ACME: `enroll-01`, `device-attest-01`, and `endorse-01`
   where the device is endorsed first ([ca](../ca/architecture.md)).
6. The cell matches the attested device against a pending claim. The claim
   takes effect.
7. The device holds an outbound session for signed configuration, signed
   commands and pushed attestation ([signed-objects.md](signed-objects.md)).

Steps 2, 5 and 7 exist today in Local mode, without the claim entry and the
signatures. In Local mode step 4 is the deployment's own address.

## 2. The binding

The device's own tenant binding decides which tenant it belongs to. The claim
never does.

| Binding | What the device carries | Where it comes from |
|---|---|---|
| Tenant image | The tenant reference and the tenant CA root, inside a signed image | The tenant's image build ([factory-image](../factory-image/architecture.md)) |
| Enrolment code | An ACME External Account Binding key ID and MAC key issued by the tenant's cell for this device; the key ID names the tenant | The cell, at pre-registration; delivered out of band |

A device on a generic image without an enrolment code is refused at first
contact: the network has no zero-touch path that picks a tenant from a claim.
This is the squatting defence. A hardware identifier is printed on labels and
known to resellers, so a claim alone must never deliver a device to anyone.

## 3. The claim

A claim is the tenant's pre-registration of one device, appended to the trust
log by go-xkms as a `device-claim` entry. It counts only under a co-signed
checkpoint.

| Field | Content |
|---|---|
| Network ID | In the envelope header ([contract.md](contract.md)) |
| Tenant | The tenant reference |
| Device identifier | A digest of the device's endorsement public key, keyed by the tenant's claim key (open decision D6). Never a serial number or MAC address |
| Profile | The profile and template the device receives |
| Expiry | When a pending claim lapses; a governed maximum |
| Signer | The tenant's go-xkms claim key, under the tenant CA |

States:

| State | Enters when | Leaves when |
|---|---|---|
| Pending | Appended | The device enrols (effective), the tenant releases it, or it expires |
| Effective | The device, bound to the same tenant, attests and its identifier matches | The tenant releases it, or the device is revoked |
| Released | The tenant appends a release entry (sold, returned, scrapped) | Never; a new claim is a new entry |
| Expired | Pending past its expiry | Never |

- **Transfer** is a release by the old tenant, then a claim and a new binding
  by the new one. The device is re-imaged or given the new tenant's code.
- **Two tenants claim one device.** Both claims stay pending. The device's
  binding names one tenant; only that tenant's claim takes effect. The other
  expires.
- **Errors at enrolment.** No pending claim for the attested identifier:
  refused, unless the tenant's policy opens the existing operator approval
  session. Claim for a different tenant than the binding: ignored. Expired or
  released claim: refused.

## 4. Hardware identifiers

Only keyed digests leave the cell. Today the device record keeps the EK
certificate and EK serial as plain fields (`DeviceBinding` in
`pkg/device/binding.go`) and the daemon logs the EK serial. Both become digests,
and the log lines go, before any record or entry is published to the network.

## 5. Continuous attestation

A device's verdict is refreshed for as long as it is enrolled, and a failed
verdict disconnects it. The platform already admits and revokes overlay
endpoints (`VTEPAdmitter` in `pkg/sdn/gateway/vtep_admission.go`, with
`DefaultOverlayVerdictMaxAge`) and VPN peers (`Service.Admit` and `Revoke` in
`pkg/sdn/gateway/services/vpn/admission.go`) on a fresh verdict; the network
reuses that pattern. Across operators the verifier is go-xkms on the cell's
hosting cluster, with reference values from the governed measurement list.
