# Peer-to-peer network (letstrust.net)

> **Status: REFERENCE** · Scope: where the peer-to-peer network's design lives, and the pages of this folder that remain the platform's · Last verified: 2026-12-22

---

The letstrust.net peer-to-peer network is its own project, above the platform.
Its design lives in the letstrust.net repository: `docs/SPEC.md` holds the
network's rows, `ROADMAP.md` their order, and the pages under `docs/` the
design. The platform builds no part of the network ([SPEC](../SPEC.md),
Boundaries); the line under the platform's SPEC table names the letstrust.net
row that carries each network row.

A confidential machine or a confidential unit serves one tenant, on a node that
hosts the network too (the project owner's decision, company ruling 2389). The
platform's part is its SPEC row `confidential-node`.

## Where each subject is

| Subject | letstrust.net page |
|---|---|
| Layers, actors, who must agree on what, the threat model | `docs/architecture.md`, `docs/threat-model.md` |
| Local, Hybrid and P2P modes and the moves between them | `docs/modes.md` |
| Accounts, operators, nodes, qualifying hardware, the network CA | `docs/admission.md`, `docs/computing-classes.md` |
| Trust roots, the genesis key set, governance votes | `docs/trust-roots.md`, `docs/voting.md` |
| Roles, pools and the reputation score | `docs/roles.md`, `docs/reputation.md` |
| The directory and search over published records | `docs/directory.md`, `docs/posture-search.md` |
| Anycast first contact, site addresses, denial of service | `docs/ingress.md`, `docs/ddos-protection.md` |
| Launch stages and their gates | `docs/launch-stages.md` |
| Signed envelopes, object types and versions | `docs/signed-objects.md`, `docs/contract.md` |
| Capability and usage records | `docs/claims.md`, `docs/resource-offering.md` |
| The order of the work | `ROADMAP.md` |

## Pages here

| Page | Platform rows | What it holds |
|---|---|---|
| [claims.md](claims.md) | `device-claims` | From an account to a provisioned device: the binding, the claim and its lifecycle |
| [signed-objects.md](signed-objects.md) | `signed-configuration`, `command-signatures` | Signed device configuration and signed destructive commands |
| [contract.md](contract.md) | `device-claims`, `signed-configuration`, `command-signatures` | The envelope and object types those rows sign; the supported device majors (§9) |
| [ownership.md](ownership.md) | `p2p-legacy-removal` | The old-design code and its removal (§6); the seams of the device rows |
| [roles-and-score.md](roles-and-score.md) | | Posture of nodes and devices (§4) |

Where one of these pages describes the network itself or names a network row,
the letstrust.net SPEC and pages are the source of truth.
