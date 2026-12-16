# Plugin marketplace

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

On the peer-to-peer network the catalog becomes a marketplace of managed services: signed records, searchable, with what is attested kept apart from what is stated. The network carries no payment. Builds on go-quicbaas `plugin-catalog`, `plugin-conformance` and `plugin-revocation`, and on the network rows `network-search` and `network-admission`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

Publish and search signed catalog records on the network, attested attributes apart from statements, with revocations read from the trust log; no price, payment or token is carried. A record is signed by its publisher and carries the publisher's verification status, the requested capabilities, the contract versions and the signed conformance result; a listing requires a verified publisher identity and a passed conformance run, states who the publisher is and never that the code is safe, and may link to terms held elsewhere. Depends on `network-search`, `network-admission` and the network's trust log (`p2p`), and on go-quicbaas `plugin-catalog`, `plugin-conformance` and `plugin-revocation`; the network's provider and consumer terms precede the first listing.
