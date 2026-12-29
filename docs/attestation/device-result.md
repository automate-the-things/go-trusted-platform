# Attestation — the result a device receives

> **Status: NORMATIVE** · Scope: the attestation result a device holds of itself · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> Feature folder: [architecture](architecture.md)

Planned, not built. This page says what a device gets from the control plane
when it has attested, and what it may do with it. The first use is the
confirmation of an update: a device keeps a new system only on the control
plane's word.

## Who owns what

go-xkms is the Verifier and owns the result. The platform defines no result
format, signs no result and keeps no copy.

| Part | Owner |
|---|---|
| The format: an EAT Attestation Result (EAR) with the AR4SI trust vector, one signed token for each layer | go-xkms row `attestation-results` |
| The round, the device's side of it, and the device's check of the answer | go-xkms row `attestation-keeper` |
| When a result is issued, how long it is valid, the key it names | go-xkms row `identity-standing`, slice `signed-result` |
| Which measurements are right for a device | go-xkms row `reference-value-sets`; the platform hands in the sets of the images it installs |
| How the round reaches the Verifier in a platform deployment, and what follows on the network | this repository |

In the terms of RFC 9334 the device is the Attester. For the uses on this page
it is also the Relying Party: it acts on a result about itself.

## How a device gets it

The device runs one round: it asks for a challenge, its TPM quotes over the
challenge bound to the connection, and it submits the evidence. The signed
results are in the answer to the submission. The server opens no connection to
the device and sends no result later. A round that does not pass brings no
result, only the typed cause.

## What the platform adds

- **Transport.** The control plane serves go-xkms's Challenge and Submit through
  the go-quicbaas SDK (slice `standing-from-go-xkms` of
  [the plan](../plans/device-standing-and-tpm-auto.md)). A round runs on one TLS
  1.3 connection with the device's own client certificate. The connection ends
  in the process that verifies: a gateway or load balancer in front passes TCP
  through.
- **Signer.** The Verifier's key signs, under a certificate of the deployment's
  CA. The device checks the chain against the CA it trusts since its enrolment.
  No node and no gateway signs or changes a result.
- **Freshness.** The platform has no window of its own. A result ends one
  `freshness` window of go-xkms after its evidence was received.
- **Reference values.** Before an update is offered to a device, the signed set
  of the new image is assigned to it beside the set of the running one (slice
  `image-values-assigned`), so the device passes on both systems. The old set is
  retired after the confirmation.
- **Quarantine.** A hold keeps a device off the network. It is not part of the
  result, and it neither gives nor takes back a confirmation.

## What a device does with it

A device that confirms its running system follows these rules:

1. It runs a round of its own in the boot it confirms. It uses no result from
   an earlier boot, from a file or from another process.
2. It accepts the answer only when go-xkms's check passes: the signature, the
   profile, the expiry, the device's own key in `cnf`, and in each result
   judged from the quote an `eat_nonce` equal to the qualifying data of the quote
   this round sent.
3. Every token in the answer affirms, and one of them is for the layer `boot`.
4. Then, and only then, it marks the running system good. The mark is the only
   thing it keeps.
5. With no answer, a refused round or a result that fails a check, it marks
   nothing. The next start takes the earlier system.

A confirmation is as strong as what the device measures. A stage the device
does not measure is not in the result, and the product's page names it.

The command `xkmsctl attestation round` does rules 1 to 3 and ends with success
only when they hold, so an update tool needs its exit status and no
cryptography of its own.

## What it is not

- Not an admission. A peer or a gateway that admits a device reads its standing
  (go-xkms `identity-standing`).
- Not the verdict feed. An operator reads verdicts through the control plane.
- Not used on a device whose evidence is a serial or DICE report with no TPM
  quote: its update is confirmed by the signed OTA commands of
  trusted-firmware.

## Consumers

| Device | Use |
|---|---|
| The i.MX 95 key appliance (trusted-imx95, row `hsm-device-lifecycle`) | `trusted-imx95-update confirm` after an update of its Linux image |

## Acceptance

On a software TPM, with two images in two sets assigned to one device: a device
that started the new image confirms it; one whose new image differs from its set
gets no affirming result and confirms nothing; a result of the boot before is
refused; a result of another device is refused; with the control plane out of
reach nothing is confirmed.
