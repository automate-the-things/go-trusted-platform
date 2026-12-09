# P2P network — Signed configuration and signed commands

> **Status: NORMATIVE** · Scope: rows `signed-configuration` and `command-signatures` (*proposed*, `future`), in every mode · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Design only. Both close a requirement the platform's [SPEC](../SPEC.md) already states (configuration signed by the CA, each secret encrypted to the device key) and serve Local mode as much as the network.

---

A hosting replica, a gateway or a stolen API session can change neither a
device's configuration nor issue it a destructive command, because the device
checks the signature itself.

## 1. Signed configuration (`signed-configuration`, *proposed*)

Provider: go-xkms `device-configuration`, extended ([ownership.md](ownership.md) §4),
re-exported by go-quicbaas. Device-side verification on small devices:
trusted-firmware `signed-object-verification` (*proposed*).

The object, a `device-configuration` COSE_Sign1 ([contract.md](contract.md)):

| Field | Content |
|---|---|
| Tenant | The tenant reference |
| Device | The digest of the device's attested key |
| Sequence | An unsigned 64-bit number, strictly increasing per device |
| Body | The configuration the profile and template produce |
| Secrets | Each secret encrypted to the device's attested key |
| Administrator set | The administrator keys valid for commands, with the count of signatures each operation class needs (§2) |
| Supported majors | The object majors the network serves this device ([contract.md](contract.md) §9) |

- **Signer.** A configuration signing key held by go-xkms under the tenant's
  CA. The device holds the tenant CA root from its binding
  ([claims.md](claims.md) §2) and verifies the chain. Rotating the signing key
  is a new certificate under the same CA.
- **Sequence storage.** The device keeps the last accepted sequence number
  where a re-flash cannot reset it: a TPM NV counter, or trusted-firmware secure
  storage on a device without a TPM.
- **Encryption.** The scheme is chosen from a standard in go-xkms's page and
  pinned there; secrets are never sent in the clear inside the signed body.

The device accepts an object only if every check passes; otherwise it keeps its
current configuration and reports the typed error on its session.

| Check | Typed error |
|---|---|
| Envelope signature and chain to the tenant CA | signature invalid |
| Network ID, tenant and device match | wrong target |
| Sequence greater than the last accepted | replayed configuration |
| Object major supported by the device | unsupported version |
| Every secret decrypts | secret undecryptable |

## 2. Signed commands (`command-signatures`, *proposed*)

Provider: go-xkms `operation-signatures` (*proposed*), re-exported by
go-quicbaas. Signing and verification are go-xkms's; the administrator key set
is IAM data held by the lower layers, never a platform registry.

Destructive operations: wipe, firmware update, policy change, key release.
Sender-constrained tokens stay for the API; they are not enough for these.

The command, a `device-command` object:

| Field | Content |
|---|---|
| Tenant | The tenant reference |
| Targets | A list of device digests, or a group with its membership sequence |
| Operation and parameters | One destructive operation |
| Nonce | Random, unique per command |
| Issued at, expires at | Expiry is at most a governed maximum after issue |
| Signatures | One or more administrator signatures over the digest of the fields above |

- **Signature form.** A FIDO2 authenticator signs authenticator data and a
  hash of client data, not an arbitrary payload. Each signature is a WebAuthn
  assertion whose challenge is the digest of the command; the device checks
  the assertion and recomputes the digest.
- **Which keys count.** The administrator set in the device's current signed
  configuration. Adding, rotating or removing an administrator is a new
  configuration object, so a device learns of it with replay protection. A
  device offline during a change keeps the old set until its next
  configuration; a removed key stays usable on that device until then.
- **How many signatures.** The tenant sets the count per operation class in
  the administrator set; the minimum is one.
- **Replay.** The device refuses an expired command and a nonce it has seen;
  it keeps seen nonces until their command's expiry.
- **Fleet commands.** One set of signatures covers every target listed, or a
  group at a stated membership sequence.
- **Lost keys.** Another administrator removes the key by configuration. With
  every administrator key lost, the tenant's recovery shares enrol a new
  administrator ([admission.md](admission.md) §1).

| Check | Typed error |
|---|---|
| Each assertion valid for a key in the current administrator set | signature invalid |
| Signature count meets the operation class's count | not enough signatures |
| This device is a target | wrong target |
| Not expired; nonce not seen | replayed command |
| Operation known to the device's major | unsupported operation |

## 3. Algorithms on small devices

Whether microcontroller-class devices verify these objects, and with which
suites, is open decision D9. The recommendation is yes, with classical
signatures (ECDSA P-256 or Ed25519); post-quantum suites on those devices come
later.
