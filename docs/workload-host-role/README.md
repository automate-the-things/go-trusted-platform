# Workload-host role

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A rule role on the peer-to-peer network for nodes that host other parties' units. go-quicbaas placement enforces it, as go-qrdb placement enforces cell hosting. It builds on `confidential-node` and `roles-and-score`; it does not define the score or the governed lists. Design: [architecture](../kubernetes/architecture.md#121-what-workload-hosting-adds-to-the-network).

## Acceptance

Grant a node the workload-host role by rule (a qualifying confidential hardware class, the governed node-image measurement, a minimum score), read from the node's capability record in the network contract (`docs/p2p/contract.md`), withdraw it the moment the node's verdict fails or goes stale, and place another party's units only on nodes that hold it; a node without confidential hardware never holds it. go-quicbaas placement enforces the role; the platform reads and presents it.
