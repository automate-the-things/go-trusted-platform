# P2P network — Architecture

> **Status: NORMATIVE** · Scope: the peer-to-peer network; SPEC row `p2p` (future) · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Design only. Ownership of each part is in [ownership.md](ownership.md); the formats every part shares are in [contract.md](contract.md).

---

## 1. Layers

| Layer | What it is | Owner | Built on |
|---|---|---|---|
| Directory | Kademlia over the stack's QUIC, holding signed, expiring records | A new Layer 0 routing library, attached to go-qrdb as a discovery backend | go-qrdb discovery; the signed envelope |
| Cells | A tenant's control-plane state, replicated by Raft with constrained placement | go-qrdb | The `raft` isolation rung; placement |
| Trust | CA pools, trust log, co-signers, governance | go-xkms, over go-qrdb's verifiable log | go-xkms checkpoints, go-qrdb `verifiable-log`, go-frost |
| Ingress | Anycast first contact, then site unicast | go-trusted-platform | `gatewayd` BGP ([ingress.md](ingress.md)) |
| Platform | Modes, admission flows, claims, device flow, search, roles, stages | go-trusted-platform | The go-quicbaas SDK |

Everything the platform uses from the first three layers reaches it through
the go-quicbaas SDK.

## 2. The stack

```
   devices · administrators · operators · other networks' clients
                     │  anycast first contact, then a site address
┌────────────────────▼─────────────────────────────────────────────────┐
│ go-trusted-platform   modes · accounts and admission flows · claims   │
│                       signed configuration and command consumers      │
│                       search screens · role decisions · launch stages │
│   gatewayd            anycast origination · health withdraw · QUIC    │
└────────────────────┬─────────────────────────────────────────────────┘
                     │  go-quicbaas SDK (the only upstream path)
┌────────────────────▼─────────────────────────────────────────────────┐
│ go-quicbaas           re-exports · service registry (private and      │
│                       published scopes) · IAM · attestation service   │
└──────────┬──────────────────────────────────────┬────────────────────┘
           │ embedded, or a cluster over a remote  │ transport
┌──────────▼───────────────────────┐  ┌───────────▼────────────────────┐
│ go-xkms   network CA pools ·      │  │ go-qrdb   cells (raft rung) ·   │
│ trust log · log entry kinds ·     │  │ placement · tenant log keys ·   │
│ governance · verifiers ·          │  │ verifiable log and co-signing · │
│ signed configuration · operation  │  │ governed activation · directory │
│ signatures                        │──▶ discovery backend              │
└──────────┬───────────────────────┘  └──────┬─────────────────┬───────┘
           │ go-frost (FROST, DKG, resharing)  │ go-quicraft      │ directory routing
           │ go-enclave (locked memory)        │ (Raft, QUIC)     │ library (Layer 0)
           │ trusted-firmware (device-side verification, secure-world signing)
```

The platform embeds go-quicbaas as a library. go-quicbaas reaches go-xkms (every
operation: keys, the CA, signing, sealing, attestation) and go-qrdb each through
one client, embedded in its process or as a dedicated cluster over a remote
transport; the remote form is scheduled after go-quicbaas's current
dev-complete set. The network's roles
(cell host, CA issuer, log node, co-signer, gateway) are assigned per node by
[roles-and-score.md](roles-and-score.md), whichever way a node runs them.

## 3. Network model

Many clusters, joined by the directory and the trust log. Each operator or
site runs its own cluster with one engine. A cell lives in one hosting cluster
whose member nodes belong to several operators and are admitted by the trust
log; many such clusters are joined by the directory and the log. This holds
for stages 0 to 2. go-qrdb's network-model page states what each member learns
from the system tenant's records and how one slow or hostile member is kept
from blocking the cluster.

Rejected: a cell's replica set spanning several operators' clusters (go-qrdb
has no cross-cluster federation, and it would put a second engine on a node).

Facts that constrain the answer: go-qrdb has no cross-cluster federation; a
Raft group has at most 64 voters and changes one member at a time; a feature
activates only when every node of a cluster advertises it; system records live
in the system tenant, an isolated store protected from every other tenant,
which every node of a cluster replicates.

## 4. Who must agree on what

One consensus protocol, Raft. No BFT protocol.

| Part | Agreement needed | Mechanism | A malicious node can | What stops it |
|---|---|---|---|---|
| Directory | None | Records signed by their owner with a sequence number and expiry; the higher sequence wins | Withhold or serve stale records | Lookups over disjoint paths; node IDs derived from the admission certificate; expiry |
| Cell | The order of one tenant's writes | Raft, 3 to 5 attested replicas | Stall; read the tenant's state if its custody boundary is broken | Replacement; commands signed by an administrator and configuration signed for the device, so a replica forges neither; co-signed checkpoints expose rollback or fork |
| Trust log | One global order | Raft among log nodes, plus co-signatures | Show different histories to different readers | Co-signer threshold `t` of `n` with `2t - n > f`, so any two quorums share an honest co-signer; checkpoint gossip |
| CA signing | None | Threshold signature | Abort a signing round | Every cheater is named (go-frost identifiable abort); robust sessions retry without them |
| Key generation, refresh, resharing | All participants agree on the result | Every participant signs the ceremony transcript | Block the ceremony | The log carries the ceremony; the blocker is named, removed by a logged reconfiguration, and the ceremony re-run |
| Governance, score | None beyond the log | Signed votes counted by a fixed rule; the score is a function of the log | Nothing | Anyone recomputes |

BFT is rejected: it needs 3f+1 replicas and a new engine, and it does not
protect confidentiality, because a replica whose boundary is broken reads the
data under either protocol.

## 5. Fault model

- A cell stays available while a majority of its replicas are live and honest.
- Its confidentiality holds while the custody boundary of every replica holds.
- Its integrity holds while the tenant's administrator keys and the co-signer
  threshold hold.
- A replica never trusts its own disk. go-quicraft does not detect rollback of
  a write-ahead log by someone who can write the data directory, so a replica
  rejoins from fresh attestation and the co-signed checkpoint.
- A gateway terminates the API front door. Only signed objects
  ([signed-objects.md](signed-objects.md)) are protected end to end from a
  gateway; every other API call is visible to whoever runs the gateway. While
  only company sites run gateways this is the company; before any other
  operator runs one, the administrator's session runs end to end to the cell.

## 6. Trust layer

### 6.1 Custody rule

A role key (CA share, log signing key, governance key, co-signer key) qualifies
only if it is used inside a custody boundary and the boundary releases it only
to a governed measurement. A threshold signing session runs wholly inside the
boundary: nonces and shares never reach a caller. Privileged nodes run a sealed,
measured image with no operator shell.

| Hardware | Needed to qualify |
|---|---|
| SEV-SNP or TDX confidential VM | A verifier in go-xkms, a sealed guest image, capable hardware |
| TPM | Key use bound to the governed image measurement by an authorized policy |
| Arm TrustZone | A signing command in the trusted application, serving go-xkms only, as a change to the trusted-firmware SPEC |
| PKCS#11 HSM, secure element | Attested key origin bound to the governed measurement |

go-enclave handles memory in every layer but does not by itself meet the rule:
it does not exclude an adversary who reads live process memory.

### 6.2 Algorithm suites

| Suite | How the pool signs | Key custody |
|---|---|---|
| Ed25519 | FROST threshold signature | Confidential-VM nodes |
| ECDSA P-256 | A quorum of whole hardware keys (FROST on P-256 yields Schnorr, not ECDSA) | TPM, HSM, secure element |
| ML-DSA-65, ML-DSA-87 | A quorum of whole keys until a threshold scheme is standardised | Confidential VM or PKCS#11 HSM; TPM once post-quantum TPM hardware ships |

- A quorum-pool issuing key lives one epoch and is endorsed in the log.
- A certificate counts only under a co-signed checkpoint.
- Checkpoints are co-signed in every active suite, so the log has post-quantum
  integrity for every tenant.
- Node-to-node transport uses hybrid ML-KEM key exchange (go-quicraft
  `pq-key-exchange`). The platform's own QUIC listeners adopt it through the
  same library.
- Suites live in a governed list.

### 6.3 Trust log

One log: the go-xkms `transparency-log`, built on go-qrdb's `verifiable-log`
(append-only Merkle tree, inclusion and consistency proofs, signed-note
checkpoints). No second log exists.

| Entry kind | Carries |
|---|---|
| `cert-issued`, `image-signed`, `revoked`, `external` | As go-xkms designs them |
| Admission | A node's admission certificate digest, its operator and attested attributes |
| Hardware-root uniqueness | A network-scoped value that makes one hardware root usable once per network |
| Device claim | A tenant-keyed device identifier digest and the tenant ([claims.md](claims.md)) |
| Measurement | A release measurement added to or retired from the governed list |
| Governance vote | A signed vote on a governed list |
| Ceremony | Transcripts of key generation, refresh and resharing |
| Delist | A signed entry that gateways and search honour |

The network log is not a tenant's log. go-qrdb's `verifiable-log` is created
per tenant; the network log is one log appended from every operator's cluster.
Its owning scope, how a node in another cluster appends to it and how it is
replicated are designed in go-qrdb's network-model page and go-xkms's page
before step D ([implementation-order.md](implementation-order.md)).

The checkpoint signature form is chosen once in go-xkms's page: go-qrdb's
design recommends the RFC 6962 tree-head signature; go-xkms implements other
forms.

### 6.4 Co-signers

- A co-signer verifies that a new checkpoint extends the last one it signed,
  then signs it in the C2SP co-signature format.
- go-qrdb's verifiable log collects and checks co-signatures.
- Threshold `t` of `n` with `2t - n > f`, where `f` is the number of
  co-signers assumed dishonest; `t`, `n` and the set are governed.
- An effect counts only under a co-signed checkpoint: a certificate, an
  admission, a claim, a governance change.
- Clients and nodes gossip checkpoints so a split view is found.

### 6.5 Governance

- Company-held k-of-n hardware keys at launch. Other seats are added by the
  constitution, itself a governed document (open decision D10).
- A vote is a signed log entry; the counting rule is fixed and anyone
  recomputes the outcome.
- Each key-set change is signed by the previous set's threshold and logged, so
  a client that was offline walks the chain forward.
- Governed lists: measurements, suites, limits, feature activations, roles and
  their seats, qualifying hardware, the co-signer set, key sets, delist
  entries.

### 6.6 Recovery

- A tenant's state is recovered with tenant-held recovery shares (go-qrdb's
  recovery key split threshold-of-N).
- A lost CA share is repaired from the others (go-frost share repair).
- Removing a replica rotates the tenant keys it held.
- Governance operations (the genesis ceremony, custody of the first keys,
  emergency retirement of a compromised measurement, recovery of the trust log
  and of the governance key set) are designed in go-xkms's governance page
  before stage 0. An emergency retirement is a vote that takes effect at once.
  A cold start needs the custodian quorum; no hosting provider holds a
  recovery key.

## 7. Cells

- A cell is the tenant's control-plane databases on go-qrdb's `raft` isolation
  rung: a dedicated Raft group per database, in the tenant's own isolated
  store. The rung is set when the tenant is created and cannot change once the
  tenant holds data.
- Before another operator hosts a cell replica, three conditions hold: every
  Raft group of the tenant logs to a dedicated log under the tenant's key
  (go-qrdb `strict-tenant-isolation`), the hosting node is a confidential
  node, and the tenant key is released to it only on appraisal. Log
  encryption alone does not exclude the hosting operator, because every
  replica applies entries in memory.
- Placement is constrained by operator, site, hardware vendor and jurisdiction
  through go-qrdb `serving-set-placement`, chosen unpredictably and
  verifiably.
- Replicas are ephemeral: a replica joins with a fresh attestation and takes
  state from the group, never from its own disk.
- Reconfiguration is logged and gated on attestation, one member at a time.
- Moving a cell between hosted and self-run nodes is replica replacement. For a
  self-managed tenant each new replica needs the tenant's share quorum.
- A confidential machine or a confidential unit serves one tenant, on the
  network too (the project owner's decision, company ruling 2389), so a cell
  shares its custody boundary with no cell of another tenant. On any other node
  the cells of several tenants may share the node's one engine. Isolation
  between cells on such a node, and resource limits between them, are designed
  in go-qrdb's page before stage 2.
- A feature marked governed activates only when the log carries the vote and
  the named epoch is reached, beside go-qrdb's automatic per-cluster gate.

## 8. Directory

- Kademlia over the stack's QUIC. Each record is a signed envelope
  ([contract.md](contract.md)) with an owner, a sequence number and an expiry.
- A directory node validates the envelope only: signature, admission of the
  signer, size, expiry. It does not parse the payload, so a new record type
  deploys without upgrading every node.
- Writes come only from admitted identities, with per-identity quotas.
- A node's ID is derived from its admission certificate.
- Lookups run over disjoint paths. Bootstrap is by anycast
  ([ingress.md](ingress.md)).
- Record types: node, service, resource, cell location.
- Service records carry attested attributes, shown apart from the provider's
  own statements ([search.md](search.md)).

## 9. Privacy

- Node admission proves a genuine hardware root used once on this network.
  Today the value is a network-scoped digest of the endorsement public key;
  Direct Anonymous Attestation (TCG, ISO/IEC 20008) replaces it once the
  hardware in use is confirmed to support it.
- A device identifier on the public log is keyed by the tenant, so it does not
  link a device across tenants and cannot be enumerated.
- What an observer learns about where a tenant's cell lives is stated in
  go-qrdb's network-model page.
- Selective-disclosure credentials are adopted at a pinned revision only after
  the base design ships. General-purpose proof systems are not used for
  consensus, the score or the log: they are public functions of a public log.
