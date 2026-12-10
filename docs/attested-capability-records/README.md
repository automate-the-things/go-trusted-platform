# Attested capability records

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Extends the network's resource records with attributes the Verifier (go-xkms, through the go-quicbaas SDK) writes from a node's evidence. The same attributes are the node labels used for TEE selection. Capacity stays the provider's statement. Design: [architecture](../kubernetes/architecture.md#121-what-workload-hosting-adds-to-the-network).

## Acceptance

Record a provider node's TEE type, processor generation and firmware (TCB) level as attested attributes the Verifier writes from the node's appraised evidence, shown apart from the provider's own statements such as capacity and usable as placement labels; an attribute the evidence does not support is never shown as attested.
