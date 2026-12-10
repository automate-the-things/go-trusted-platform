# Signed usage records

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Gives providers and consumers a shared, provable record of what was allocated. It carries no coin, payment, escrow or reward; any settlement between the parties happens outside the network. Design: [architecture](../kubernetes/architecture.md#121-what-workload-hosting-adds-to-the-network).

## Acceptance

Record each allocation (node class, memory, storage, time) as a usage record signed by the provider's node and countersigned by the consumer's control plane, appended to a log in which both can prove inclusion; the records are evidence only, settlement happens outside the network, and the network carries no payment.
