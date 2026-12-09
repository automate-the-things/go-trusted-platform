# P2P network — Modes

> **Status: NORMATIVE** · Scope: rows `p2p-mode` and `hybrid-mode` (*proposed*, `future`) · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Design only. See [ownership.md](ownership.md) for the seams.

---

## 1. The three modes

| Mode | Control plane runs | Joined to the network | Scope |
|---|---|---|---|
| Local | On the deployment's own cluster | No | A deployment |
| Hybrid | On the deployment's own cluster | Yes: it publishes records, uses the network CA and log, and may co-sign | A deployment |
| P2P | In a cell hosted by network nodes | Yes | A tenant |

`hosted-control-plane` (future) is a separate mode: a managed control plane run
by one provider. These pages do not change its row.

## 2. Local

Today's product, unchanged. A Local deployment needs nothing from the network
and publishes nothing.

## 3. Hybrid (`hybrid-mode`, *proposed*)

A deployment keeps its own cluster and data and joins the network to:

- publish node, service and resource records, so its services appear in
  network search;
- take network-facing certificates from the network's threshold CA and log its
  effects (admissions, claims, certificates) on the trust log;
- serve as a co-signer of log checkpoints, if its co-signer key meets the
  custody rule ([architecture.md](architecture.md) §6.1).

Each reaches the platform through the go-quicbaas SDK. A Hybrid deployment never
hosts another tenant's cell.

The deployment keeps its own go-xkms CA for its tenants and devices. What the
network CA issues to a Hybrid deployment is open decision D4; the
recommendation is network-facing identities only (its admission certificate,
its published records' signing keys), with no cross-signing, so a device
enrolled in Local mode keeps trusting what it trusted.

Co-signers on ordinary hardware with a TPM qualify only if their key use is
bound to a governed measurement. The co-signer set is governed, so Hybrid
co-signers joining or leaving change `n` only by vote.

## 4. P2P (`p2p-mode`, *proposed*)

The tenant runs no server. Its control-plane state is a cell
([architecture.md](architecture.md) §7) with three to five replicas on attested
nodes that operators run. The tenant's account creates the cell
([admission.md](admission.md) §1).

What the platform adds: the mode switch, the account flow, publishing the
cell's location as a directory record, and the device flow, which is the same in
every mode ([claims.md](claims.md)).

Key custody for a tenant with no server: the cell's data keys live only inside
the replicas' custody boundaries and are released to a replica that joins with a
fresh attestation. The tenant holds the recovery shares; a tenant that loses
every administrator and its recovery shares loses its cell, because no operator
can open it.

## 5. Moves between modes

| From | To | How | Condition |
|---|---|---|---|
| Local | Hybrid | The deployment joins: its nodes are admitted ([admission.md](admission.md) §3) and it starts publishing | The deployment's measurement is on the governed list |
| Hybrid | Local | The deployment withdraws its records; its admission is revoked by a logged entry | None |
| Local or Hybrid tenant | P2P | Replica replacement: network nodes join the tenant's Raft groups one at a time, then the self-run replicas leave | The tenant is on the `raft` rung in its own store, with its Raft log under its own key |
| Local or Hybrid tenant on another rung | P2P | Export from the deployment and import into a new cell | go-qrdb tenant export and import, designed before stage 1 |
| P2P | Local or Hybrid | Replica replacement in the other direction; each self-run replica needs the tenant's share quorum | The receiving deployment is the tenant's |

A tenant's isolation rung is fixed once it holds data, so a deployment that may
move tenants to P2P creates them on the `raft` rung.

## 6. Fault model

As [architecture.md](architecture.md) §5. Operators are assumed hostile to
availability; confidentiality rests on every replica's custody boundary;
integrity rests on administrator keys and the co-signer threshold.
