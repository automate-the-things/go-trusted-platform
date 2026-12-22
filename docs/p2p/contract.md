# P2P network — Compatibility contract

> **Status: NORMATIVE** · Scope: every signed object, record and wire protocol of the peer-to-peer network, in every project · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Formats change freely until launch stage 1 and are frozen from it ([letstrust.net `docs/launch-stages.md`](README.md)).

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
| `node-record`, `service-record`, `resource-record`, `cell-location` | go-qrdb directory backend; go-quicbaas published scope | [letstrust.net `docs/directory.md`](README.md), [letstrust.net `docs/posture-search.md`](README.md) |
| `admission-request` | go-xkms | [letstrust.net `docs/admission.md`](README.md) |
| `device-claim` | go-xkms | [claims.md](claims.md) |
| `device-configuration` | go-xkms | [signed-objects.md](signed-objects.md) §1 |
| `device-command` | go-xkms | [signed-objects.md](signed-objects.md) §2 |
| `governance-vote` | go-xkms | [letstrust.net `docs/voting.md`](README.md) |
| `site-referral` | go-trusted-platform | [letstrust.net `docs/ingress.md`](README.md) |
| `capability-record` | go-xkms (the Verifier writes and signs it) | §12 |
| `usage-record` | go-quicbaas (the service plane that allocates); the log is go-qrdb `verifiable-log` | §13 |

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
  previous set's threshold ([letstrust.net `docs/trust-roots.md`](README.md)). The
  chain is served at first contact.
- A device below the minimum supported major is refused at first contact with
  a typed error that names the minimum, and is re-imaged before it enrols.
- A frozen contract is superseded only by a new major with its own window, never
  by an in-place change.

## 10. Algorithm agility and limits

- Suites live in a governed list. Identifiers and digests carry their hash
  algorithm. Checkpoints are co-signed in every active suite.
- Record size, lifetimes, quotas and thresholds are governed parameters, not
  constants. Their first values are set in each owning project's engineering page from the stage 0 load tests and then voted onto the governed list.

## 11. Proof

- Committed test vectors for every signed object, in its owning project.
- A fuzz target for every parser.
- A current-with-previous compatibility matrix in CI for every network
  protocol.

## 12. Capability record

What a provider's node is, as appraised. Object type `capability-record`, a
COSE_Sign1 envelope (§2) signed by the Verifier that produced the attestation
result. It is the source of the workload-host rule
([roles-and-score.md](roles-and-score.md)), of the attested attributes search
shows ([letstrust.net `docs/posture-search.md`](README.md)) and of placement labels.

The record's format version is the major version in the envelope's protected
header (§2); a verifier refuses a major it does not serve. Signature and hash
algorithm identifiers follow the cryptographic agility contract (go-xkms
`docs/crypto-agility/engineering.md`). A new hardware platform is a new
registered evidence format with its trust anchor and reference values; this
record's format does not change.

The provider's own statements stay in its `resource-record`, which the node
signs. The capability record cites that record and never copies a statement
into an attested field.

| Field | Source | Rule |
|---|---|---|
| `node` | The envelope the node enrolled with | Digest of the node's identity public key, with its hash algorithm |
| `operator` | The node's admission certificate | The operator account that admitted the node |
| `attestation_result` | The Verifier | Identifier of the attestation result every attested field below comes from |
| `platform_class` | Appraised evidence | A value from go-xkms's registry of evidence formats; its shipped entries are `tpm`, `sev-snp`, `tdx` and `trustzone` |
| `hardware_vendor` | The endorsement chain the evidence verified against | The vendor named by the chain's root |
| `processor_generation` | Appraised evidence | The generation the evidence identifies; absent when the evidence does not identify one |
| `tcb` | Appraised evidence | The firmware (TCB) level the evidence reports, in the class's own form |
| `node_image_measurement` | Appraised evidence | The launch or boot measurement, with its hash algorithm; it is on the governed list |
| `resource_record` | The directory | Digest of the node's current `resource-record`, which holds the stated attributes: capacity, site, jurisdiction and custody class |
| `issued_at`, `expires_at` | The Verifier | The validity of the record; never longer than the validity of the attestation result |

Rules:

- A field in the table whose source is the evidence is written only from
  evidence the Verifier appraised as affirming. An attribute the evidence does
  not support is absent; it is never filled from the node's statement.
- The Verifier issues a new record on every appraisal of the node. A record
  past `expires_at`, or one whose attestation result is no longer affirming,
  is void: search shows no attested attribute from it, it yields no placement
  label, and the workload-host role lapses.
- A reader shows attested fields apart from the statements of the cited
  `resource-record` and names the attestation result beside them.
- Placement labels: each attested field and each stated attribute becomes one
  node label of the same name (`platform_class`, `hardware_vendor`,
  `processor_generation`, `tcb`, `node_image_measurement`, `operator`, `site`,
  `jurisdiction`). A label from a statement is marked as stated. The go-quicbaas
  placement engine and fleet-role placement read them as constraints and
  spread keys; go-qrdb `serving-set-placement` reads them through its node
  attribute seam.
- Placement is advisory. A consumer relies on the record for search and
  placement only, and its own Verifier appraises the node's fresh evidence
  before any key is released to it.

Refusals, each a typed error: the signer is not an admitted Verifier; the cited
attestation result is unknown or not affirming; `platform_class` is not on the
qualifying-hardware list; the cited `resource-record` is not the node's
current one; the record is expired.

## 13. Usage record

What a provider's node allocated to a consumer, and when. Object type
`usage-record`. It is evidence only: it has no price, currency or rate field,
the network settles nothing, and it carries no payment.

The record's format version is the major version in the envelope's protected
header (§2). Signature and hash algorithm identifiers follow the cryptographic
agility contract (go-xkms `docs/crypto-agility/engineering.md`).

| Field | Rule |
|---|---|
| `provider_node` | Digest of the providing node's identity public key, with its hash algorithm |
| `provider_operator` | The operator account of that node |
| `consumer_tenant` | The consuming tenant |
| `capability_record` | Digest of the node's capability record in force at the start of the interval; it fixes the allocation class |
| `allocation_class` | The `platform_class` and `processor_generation` of that capability record |
| `memory_bytes` | Memory allocated to the consumer's node or units over the interval |
| `storage_bytes` | Storage allocated over the interval |
| `interval_start`, `interval_end` | The allocation interval; intervals of one chain do not overlap |
| `sequence` | Position in the chain of one provider node and one consumer tenant; starts at 1 and rises by 1 |
| `previous` | Digest of the record at `sequence - 1`, with its hash algorithm; empty at `sequence` 1 |

Signatures and order:

1. The provider's node signs the payload as a COSE_Sign1 envelope (§2) with its
   node identity key.
2. The consumer's control plane verifies it and countersigns the
   provider-signed envelope, bytes as received, with a key of the consumer
   tenant.
3. The countersigned record is appended to a verifiable log (go-qrdb
   `verifiable-log`). Each party keeps the inclusion proof and the checkpoint
   it was proved against.

A record counts only with both signatures and an inclusion proof. Either party
proves a chain by presenting its records in sequence with their proofs; a gap
or a `previous` that does not match is visible to both.

Refusals, each a typed error: the provider node does not hold the workload-host
role at `interval_start`; the cited capability record is not the node's or was
void at `interval_start`; `sequence` is not the next in the chain; `previous`
does not match; the interval overlaps the chain's last record; the provider's
signature or the countersignature does not verify.

The interval length and the retention of usage records are governed parameters
(§10).
