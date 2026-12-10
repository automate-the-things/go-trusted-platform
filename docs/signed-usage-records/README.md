# Signed usage records

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Gives providers and consumers a shared, provable record of what was allocated. It carries no coin, payment, escrow or reward; any settlement between the parties happens outside the network. Design: [architecture](../kubernetes/architecture.md#121-what-workload-hosting-adds-to-the-network).

## Acceptance

Record each allocation (allocation class, memory, storage, interval) as the usage record of the network contract (`docs/p2p/contract.md`): signed by the provider's node with algorithms identified per the cryptographic agility contract (go-xkms `docs/crypto-agility/engineering.md`), countersigned by the consumer's control plane, chained to the previous record and appended to a log in which both can prove inclusion; the records are evidence only and carry no price, settlement happens outside the network, and the network carries no payment. The record carries a plugin's declared usage dimensions beside the allocation (go-quicbaas `plugin-metering`).
