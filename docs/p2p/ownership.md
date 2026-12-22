# P2P network — Ownership and seams

> **Status: NORMATIVE** · Scope: SPEC rows `p2p-legacy-removal`, `device-claims`, `signed-configuration` and `command-signatures` · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Lower-project row names marked *proposed* are not in their SPEC yet; each owning project's SPEC fixes its row text. The platform's rows are in its [SPEC](../SPEC.md). The owning project's SPEC is the source of truth for its rows.

---

## 1. What go-trusted-platform owns

- The **modes**: Local, Hybrid and P2P, and the moves between them
  ([letstrust.net `docs/modes.md`](README.md)).
- The **account, operator and node flows**: the screens, API routes and
  gateway steps that create an account, onboard an operator and admit a node
  ([letstrust.net `docs/admission.md`](README.md)). Identities, keys and certificates are the
  lower layers'.
- The **device flow** in every mode: pre-registration, claim, first contact,
  enrolment, the outbound session ([claims.md](claims.md)).
- The **consumer side** of signed configuration and signed commands: the admin
  path that requests them and the device agent that verifies them
  ([signed-objects.md](signed-objects.md)).
- **Role decisions** taken on attested capability and the score, and the
  enrolment and access gates on posture ([roles-and-score.md](roles-and-score.md)).
- **Search** presentation: screens, the API route, attested attributes shown
  apart from a provider's statements ([letstrust.net `docs/posture-search.md`](README.md)).
- **Anycast ingress** in `gatewayd`: origination, health withdraw, the move to
  site addresses, address validation on its listeners ([letstrust.net `docs/ingress.md`](README.md)).
- **Launch stages** as the platform presents them; each capability's owner
  enforces its own gate ([letstrust.net `docs/launch-stages.md`](README.md)).

The platform never builds the directory, a cell engine, a CA, a log, a
governance store, a key registry or a search index of its own. Each is a
provider row in its owning project, re-exported by go-quicbaas.

## 2. Seams

Each seam is three rows: the provider's row, the go-quicbaas re-export row and
the platform's consumer row.

| Capability | Provider row | go-quicbaas re-export | Platform consumer |
|---|---|---|---|
| Directory records | go-qrdb `directory-discovery` (*proposed*), over the directory routing library | `service-registry` published scope (changed, *proposed*) | `p2p-mode`, `network-search` |
| Cells on other operators' nodes | go-qrdb `tenant-isolated-by-default`, `strict-tenant-isolation` (in progress; it carries the dedicated log under the tenant's key), `serving-set-placement` (planned), `ephemeral-replica-join` (*proposed*) | placement re-export (*proposed*) | `p2p-mode` |
| Governed activation | go-qrdb `governed-activation` (*proposed*) | activation re-export (*proposed*) | `launch-stages` |
| Node admission | go-xkms network CA and ACME `device-attest-01`, `log-entry-kinds` (*proposed*) | admission re-export (*proposed*) | `network-admission` |
| Threshold CA | go-xkms `threshold-ca`, `ca-suites` (*proposed*) | threshold CA re-export (*proposed*) | `p2p-mode`, `hybrid-mode` |
| Trust log and co-signing | go-xkms `transparency-log` (in progress), `log-entry-kinds` (*proposed*); go-qrdb `log-cosigning` (*proposed*) | `transparency-log` (planned); co-signing re-export (*proposed*) | `device-claims`, `hybrid-mode`, `roles-and-score` |
| Governance | go-xkms `governance` (*proposed*) | governance re-export (*proposed*) | `roles-and-score`, `launch-stages` |
| Signed device configuration | go-xkms `device-configuration` (planned; extended, see §4) | configuration re-export (*proposed*) | `signed-configuration` |
| Signed destructive commands | go-xkms `operation-signatures` (*proposed*) | `operation-signatures` re-export (*proposed*) | `command-signatures` |
| Network score | go-xkms `network-score` (*proposed*), with the log | score re-export (*proposed*) | `roles-and-score` |
| Search index | go-quicbaas `directory-search` (*proposed*), with the registry | (provider is go-quicbaas) | `network-search` |
| Continuous attestation | go-xkms `continuous-attestation` (planned), `confidential-vm-appraisal` (planned) | `attestation` | `network-admission`, `roles-and-score` |
| Device-side verification on small devices | trusted-firmware `signed-object-verification` (*proposed*) | (device side, no re-export) | `signed-configuration`, `command-signatures` |

## 3. Work by project, bottom-up

| Project | Exists | New or changed |
|---|---|---|
| go-enclave | `confiner-sev-snp` in progress; `confiner` future | Nothing new |
| go-frost | Five RFC 9591 suites, refresh, repair, identifiable abort; its first SPEC is a draft | SPEC lands first; `dkg` (round functions from go-frostdkg), `resharing`; identifiable abort is the default for pools; memory through go-enclave |
| go-frostdkg | No SPEC; no transport runs the DKG; refresh and repair duplicate go-frost | Round functions move to go-frost; duplicates removed |
| go-quicraft | `compatibility`, `membership-changes`, `pq-key-exchange` shipped | `fault-model` (disk rollback included), `formal-model` (membership change) |
| go-qrdb | `verifiable-log`, `rate-limit`, `attested-caller`, `cluster-verification` shipped; `strict-tenant-isolation` in progress; `rolling-upgrades`, `wire-version` planned | The network-model page first. `tenant-isolated-by-default` (every tenant in its own store; no shared store); `serving-set-placement`, `ephemeral-replica-join`, `governed-activation`, `log-cosigning`, the network-wide log, `directory-discovery` |
| Directory routing library (new, Layer 0) | Nothing | A repository, a layer and a registry row in the handbook; Kademlia over the stack's QUIC; knows nothing about record content |
| go-xkms | `transparency-log`, `tpm-policies`, `attestation-verifier` in progress; `device-configuration`, `continuous-attestation` planned; `post-quantum`, `frost-threshold-signing` shipped | go-qrdb pin moves past the checkpoint signing seam. `threshold-ca`, `ca-suites`, `confidential-vm-appraisal`, `log-entry-kinds`, `governance`, `custody-binding`, `cose-ml-dsa`, `operation-signatures`; `device-configuration` extended |
| go-quicbaas | `service-registry` shipped (tenant-private); `transparency-log` planned; `attestation` | `service-registry` gains a published scope; re-exports for every provider row above |
| trusted-firmware | `optee-trustzone`, `optee-vault-ta` future; the trusted application holds no keys | `signed-object-verification`; a signing command serving go-xkms only, as a change to its SPEC |
| go-trusted-platform | `p2p` future; `p2p-legacy-removal` planned; `p2p-mode`, `hybrid-mode`, `network-admission`, `device-claims`, `signed-configuration`, `command-signatures`, `roles-and-score`, `anycast-ingress`, `launch-stages`, `content-distribution` future; `network-search` planned; `hosted-control-plane` future; `sev-snp` planned; old-design code (§6) | Each platform row built once its provider and re-export rows exist |
| go-vulnscan, trusted-posture | Scanner and scoring platform | Posture evidence and scores ([roles-and-score.md](roles-and-score.md) §4); seam rows drafted in trusted-posture and go-xkms, with findings private to the tenant |

## 4. Provider rows that change

- **go-xkms `device-configuration`** today delivers a pre-defined configuration
  over the device's ACME session. It gains: the object is signed,
  sequence-numbered and carries each secret encrypted to the device's attested
  key ([signed-objects.md](signed-objects.md) §1).
- **go-quicbaas `service-registry`** today is tenant-private, lease-backed and
  ordered. It gains a published scope: records signed by their owner, visible
  across tenants, held in the directory, expiry-based and unordered. The two
  scopes share one API; a caller names the scope.

## 5. Rejected alternatives

| Alternative | Why it is rejected |
|---|---|
| A platform-owned DHT or the existing libp2p path | Peer discovery is go-qrdb's; the platform would run a second discovery stack and import below go-quicbaas |
| A second Raft host or datastore for cells | One engine and one datastore per deployment |
| A platform CA, or a threshold CA in the platform | The go-xkms CA is never replaced |
| BFT consensus, or PBFT with VRF coordinator selection | 3f+1 replicas and a new engine, and no confidentiality gain |
| A coin, token, escrow or payment between parties | Not part of the network |
| Reputation computed by a node and reported | The score is a public function of the public log |
| Bearer tokens alone for destructive commands | A replica or a stolen session forges them; the device checks an administrator signature |
| Unsigned configuration over an authenticated channel | A hosting replica could change it |
| Plain hardware identifiers on the log or in the directory | They link a device across tenants and can be enumerated |
| A claim that binds a device to a tenant | Anyone who knows a printed identifier could take the device ([claims.md](claims.md) §2) |
| A platform-side administrator key registry | The administrator key set is IAM data in the lower layers |
| Merging P2P into `hosted-control-plane` | A managed control plane run by one provider is a different trust model |
| A browser extension; AI arbitration | Not part of the network |

## 6. Old-design code, removed

| What | Where it was | State before removal |
|---|---|---|
| libp2p node and identity | `pkg/sdn/gateway/p2p/` (`platform_p2p` tag) | No daemon constructed it |
| DHT IPAM backend | `pkg/sdn/ipam/backends/dht.go`, registered by `pkg/app/sdn_ipam_backends_p2p.go` (same tag) | The registration had no caller |
| Build switch | `WITH_P2P` in the `Makefile`; inverse `!platform_p2p` tags on the production files | A tagged build dropped the production IPAM backend |
| The `dht` IPAM backend name and its error | `pkg/sdn/dhcp/types.go`, `pkg/sdn/config.go`, `pkg/app/sdn.go` | Configuration validation in the default build |
| libp2p modules in `go.mod` | | Part of what held the platform's QUIC library |
| Gateway reputation, age and uptime gate | `pkg/sdn/gateway/types.go` (`MinReputation`, `MinAgeDays`, `MinUptimePct`), `pkg/sdn/gateway/node.go`, `pkg/sdn/gateway/commands/assembly.go` | Compiled into the default gateway and served on REST, gRPC, the CLI and the SDK wire type; a node set its own figures, so it controlled nothing |

`p2p-legacy-removal` removed all of it, with the documents that described it
(in [gateway](../gateway/), [IPAM](../sdn/ipam/) and
[build tags](../configuration/build-tags.md)): nothing in the new design
replaces it by interface. gRPC `GatewayStatus` reserves field 5 and the name
`reputation`; a `dht` IPAM backend is refused as unknown; and
`pkg/arch/p2plegacy_test.go` fails on a libp2p module or import, the
`platform_p2p` tag or `WITH_P2P`. `make integration-test-p2p-legacy-removal`
runs the suite that proves it on every transport. The `quic-go` pin in
`go.mod` remains: no libp2p module needs it any more; it waits on #933.
