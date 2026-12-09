# P2P network — Compatibility contract

> **Status: NORMATIVE** · Scope: every signed object, record and wire protocol of the peer-to-peer network, in every project · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Formats change freely until launch stage 1 and are frozen from it ([launch-stages.md](launch-stages.md)). Adopting this contract as a handbook convention is open decision D17.

---

Every page in this folder and every lower project's network page cites this
contract for the format of what it signs, stores or sends.

## 1. Network identity

- A genesis document holds the network name and the first governance key set.
  Its hash is the network ID.
- The network ID is bound into every signature, every handshake and the
  checkpoint origin line.
- A testnet has its own genesis document and ID, so its objects never verify
  on the production network.

## 2. Signed envelopes

Three envelopes, each where the stack already builds it:

| Envelope | Used for | Owner |
|---|---|---|
| COSE_Sign1 (RFC 9052) over a protobuf payload | Directory records, admission requests, claims, signed configuration, commands, votes | go-xkms signs and verifies |
| Signed note (C2SP) | Log checkpoints and co-signatures | go-qrdb `verifiable-log`, go-xkms |
| DSSE with an in-toto statement | Image signatures, posture results | go-xkms |

COSE_Sign1 protected header, every field required:

| Field | Header label | Rule |
|---|---|---|
| Algorithm | `alg` (1) | A suite on the governed list |
| Key ID | `kid` (4) | A digest of the signer's public key, with its hash algorithm |
| Object type | `typ` (16) | One name per object, from §5 |
| Major version | private label fixed in the network's protobuf schema | The object's schema major |
| Network ID | private label fixed in the network's protobuf schema | Equal to the verifier's network ID |

- Verifiers check the bytes as received and never re-encode.
- Unknown protected-header labels are a verification failure; unknown
  unprotected labels are ignored.
- A signature by an administrator's FIDO2 authenticator is carried as a
  WebAuthn assertion over the digest of the payload
  ([signed-objects.md](signed-objects.md) §2); the envelope names that form in
  `alg`.
- The post-quantum COSE identifiers are adopted at one pinned revision
  (go-xkms `cose-ml-dsa`).

## 3. Schema rule

- Protobuf payloads. Fields are only added; field numbers and types never
  change; a removed field's number is reserved.
- A protobuf breaking-change check gates CI in every project that owns a
  network schema.
- Each object type's schema lives in its owning project, which publishes it
  with test vectors (§9).

## 4. Directory nodes validate the envelope, not the payload

A directory node checks signature, signer admission, size and expiry, and
stores the payload opaque. A new record type therefore needs no directory
upgrade.

## 5. Object types

| Type | Owner | Page |
|---|---|---|
| `node-record`, `service-record`, `resource-record`, `cell-location` | go-qrdb directory backend; go-quicbaas published scope | [architecture.md](architecture.md) §8, [search.md](search.md) |
| `admission-request` | go-xkms | [admission.md](admission.md) |
| `device-claim` | go-xkms | [claims.md](claims.md) |
| `device-configuration` | go-xkms | [signed-objects.md](signed-objects.md) §1 |
| `device-command` | go-xkms | [signed-objects.md](signed-objects.md) §2 |
| `governance-vote` | go-xkms | [architecture.md](architecture.md) §6.5 |
| `site-referral` | go-trusted-platform | [ingress.md](ingress.md) §3 |

## 6. Transport

- One ALPN identifier per protocol major.
- A node accepts its current and its previous wire version, as go-quicraft
  does; the switch is committed through the Raft log once every member runs
  the new version, and is never reversed.

## 7. State changes

- Cluster features activate as go-qrdb's feature gate does: when every node of
  a cluster advertises them.
- Network-wide features activate by governance vote at a named epoch.

## 8. Release lifecycle

1. Publish a reproducible release with an SBOM.
2. Governance adds its measurement to the governed list.
3. Nodes upgrade and rejoin with fresh attestation.
4. Governance activates the release's features.
5. Governance retires the old measurement after the window on the governed
   list.

## 9. Devices in the field

A device can stay offline for years and boot against a much newer network.

- The network serves every object major on the governed list of supported
  device majors. A major leaves the list only by vote, after its window.
- A device's image carries the genesis key set or a later one. It reaches the
  current key set by walking the chain of key-set changes, each signed by the
  previous set's threshold ([architecture.md](architecture.md) §6.5). The
  chain is served at first contact.
- A device below the minimum supported major is refused at first contact with
  a typed error that names the minimum, and is re-imaged before it enrols.
- A frozen contract is superseded only by a new major with its own window, never
  by an in-place change.

## 10. Algorithm agility and limits

- Suites live in a governed list. Identifiers and digests carry their hash
  algorithm. Checkpoints are co-signed in every active suite.
- Record size, lifetimes, quotas and thresholds are governed parameters, not
  constants. Their first values are open decision D16.

## 11. Proof

- Committed test vectors for every signed object, in its owning project.
- A fuzz target for every parser.
- A current-with-previous compatibility matrix in CI for every network
  protocol.
