# P2P network — Search

> **Status: NORMATIVE** · Scope: row `network-search` (*proposed*, `future`) · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Design only. Which project builds the index is open decision D8; the requirements below bind wherever it lives.

---

## 1. What is searchable

| Record | Published by | Holds |
|---|---|---|
| `service-record` | A tenant or operator, through the go-quicbaas registry's published scope | A service endpoint, its provider's statements, and the attested attributes of the nodes serving it |
| `resource-record` | An operator | Capacity a node offers to roles: hardware class, custody class, site, jurisdiction |

Tenant-private registry records are never published and never searchable.

## 2. Why an index

A Kademlia overlay answers "the record for this key". Search by attribute or
text needs an index built from the published records. The index is derived
state: it can be rebuilt from the records at any time and holds nothing the
records do not.

## 3. Requirements

| Property | Rule |
|---|---|
| Authentic | Every result is the signed record itself; the client verifies it ([contract.md](contract.md)) |
| Complete | Not guaranteed, and the result says so; a missing record is an availability fault, not a forgery |
| Attested versus stated | Attested attributes come from admission entries and verdicts; a provider's statements are shown apart and labelled as such |
| Ranking | Match on attested attributes first, then the operator score ([roles-and-score.md](roles-and-score.md) §2) |
| Spam | Only admitted identities publish, within per-identity quotas; a record from a suspended or revoked node is dropped |
| Delist | A delist entry removes the record from results and from gateway routing at the first co-signed checkpoint that carries it |
| Freshness | Expired records are never returned |

## 4. What the platform does

- The search screens and the API route, on every transport the platform serves.
- The presentation of attested attributes apart from statements.
- Publishing a deployment's or tenant's records in Hybrid and P2P modes,
  through the registry's published scope.
