# P2P network — Implementation order

> **Status: NORMATIVE** · Scope: the order of work for the peer-to-peer network in every project · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Build steps are lettered A to H, apart from the launch stages 0 to 3.

---

## 1. Rules

- Bottom-up. A platform row is built only after the provider and re-export
  rows it consumes exist in their SPECs and ship.
- Each owning project writes its own design page first; a name it uses resolves
  in its SPEC or its code.
- Row text is the owner's. Rows are drafted as seam pairs and go to the owner
  before they merge.
- Network work takes only capacity that release-candidate work cannot use.
  letstrust.com opens after the platform runs stable and production-ready in
  colocation.
- The platform's [SPEC](../SPEC.md) Boundaries: the platform never builds the
  network's directory, cell engine, CA, trust log, governance store, key
  registry or search index of its own; its part is the rows whose Detail is
  this folder, each built only once its provider and re-export rows exist.

## 2. Lower-layer prerequisites

| # | Project | Prerequisite | Needed by |
|---|---|---|---|
| 1 | Handbook | Ownership rows for the network in `00`, a registry row for the directory routing library in `02`, the platform architecture page linking this folder | A |
| 2 | go-frost | Its first SPEC; then `dkg` and `resharing` | D |
| 3 | go-quicraft | `fault-model`, `formal-model` | D |
| 4 | go-qrdb | The network-model page (settles open decision D1), before any other network page in go-qrdb, go-xkms or here | A |
| 5 | go-qrdb | Per-tenant isolated stores: `tenant-isolated-by-default` (no shared tenant store; every tenant in its own store, in every build) and `strict-tenant-isolation` complete | D |
| 6 | go-qrdb | `strict-tenant-isolation` (the dedicated log under the tenant's key), `ephemeral-replica-join`, `serving-set-placement`, `governed-activation`, `log-cosigning`, the network-wide log, `rolling-upgrades`, `wire-version` | D |
| 7 | go-qrdb | `directory-discovery`, over the routing library | E |
| 8 | Directory routing library | Repository, layer, SPEC, the library | E |
| 9 | go-xkms | go-qrdb pin moved; `transparency-log` complete; `device-configuration` extended; `operation-signatures` | C |
| 10 | go-xkms | `log-entry-kinds`, `governance`, `threshold-ca`, `ca-suites`, `custody-binding`, `confidential-vm-appraisal`, `cose-ml-dsa`, `continuous-attestation` | D |
| 11 | trusted-firmware | `signed-object-verification`; the signing command only on the owner's word (D14) | C, D |
| 12 | go-quicbaas | Re-exports of 9 and 11; the tenant isolation type passed through, never left empty | C |
| 13 | go-quicbaas | Re-exports of 5 to 7 and 10; the registry's published scope; search (if D8 places it here) | D, E |

go-qrdb has no shared tenant store: every tenant, the system tenant included,
has its own isolated store, protected from every other tenant. Prerequisites 5
and 12 complete that in go-qrdb and go-quicbaas before any cell exists.

## 3. Build steps

| Step | Work | Entry | Exit | Proof |
|---|---|---|---|---|
| **A. Decide and record** | Handbook rows; go-qrdb network-model page; the other lower design pages bottom-up; this folder revised against them; rows drafted as seam pairs | This folder | Every name in every page resolves in a SPEC or in code; the owner has signed each row's text | Link and name checks; a table per platform row of its provider and re-export rows with their SPEC lines |
| **B. Remove the old design** | `p2p-legacy-removal` ([ownership.md](ownership.md) §6) | The owner's word (D3); independent of A | No libp2p module in `go.mod`; no `platform_p2p` tag; no reputation field on any transport | Default build and tests unchanged; an architecture test that fails on a libp2p import or the tag; the QUIC library hold lifted |
| **C. Signatures for every mode** | Prerequisites 9, 11, 12; platform `signed-configuration`, `command-signatures`; plain identifiers out of records and logs | [signed-objects.md](signed-objects.md); the envelope in [contract.md](contract.md) | A device refuses unsigned, altered and replayed configuration and an unsigned or replayed destructive command, on a server-class and a microcontroller-class device | Test vectors; a test with a malicious server between administrator and device; a fuzz target per parser |
| **D. Trust layer and cells** | Prerequisites 2 to 6, 10, 13 | A; `strict-tenant-isolation` and `transparency-log` complete | A threshold-pool certificate is logged and co-signed; a fork shown to two readers is detected; a replica rejoins from attestation only | Fault-injection harness extended; formal models checked in CI; rehearsed refresh, resharing and key rotation |
| **E. Directory** | Prerequisites 7, 8; the registry's published scope; search | A; the admission entry kind from D | Signed records published, expired and found across clusters | A simulation at tens of thousands of nodes under churn with a stated share of hostile nodes, lookup success and eclipse resistance against stated targets |
| **F. Ingress** | Platform `anycast-ingress`, company sites only | `gateway-supervisor` and `attestation` far enough along; can run beside D and E | Failover between two sites with no lost enrolment; no flap under a failing check; the last site never withdrawn | BGP lab test; verifier-outage test; load test at the stated limits |
| **G. Platform rows** | `network-admission`, `hybrid-mode`, `device-claims`, `network-search`, `roles-and-score`, `launch-stages`, then `p2p-mode` | D, E and F done for the rows each consumes | Stage 0 entry ([launch-stages.md](launch-stages.md) §2) | End-to-end tests per row in every mode |
| **H. Launch** | The stage gates | Stage 0 running | Stage 1, then 2, then 3, each on its exit criteria | As [launch-stages.md](launch-stages.md) lists |

Steps B and C stand on their own: B removes dead and contradictory code, and C
closes a requirement the platform's SPEC already states, in the mode customers
run today.

## 4. Documents that change with the rows

| Where | Pages |
|---|---|
| go-trusted-platform | SPEC, ROADMAP, README, the docs index, deployment, IAM, provisioning (configuration delivery), auth, BGP, gateway, CA, cluster, tenant, build tags, IPAM, proxy |
| go-quicbaas | SPEC; service registry; attestation; IAM; service plane |
| go-xkms, go-qrdb, go-quicraft, go-frost, trusted-firmware | SPEC and the feature folder of each new or changed row |
| Handbook | `00`, `01`, `02`, `07`, `15`; release versioning and API conventions (the compatibility contract, if D17 adopts it); build tags; public hygiene (the ASN and allocated networks) |
