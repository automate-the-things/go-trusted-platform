# Platform network over a provider network

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

How the SDN, tenant VRFs and the overlay meet a cloud virtual network. The provider network is an underlay only.

## Acceptance

Nodes on a provider network join the platform overlay with its encrypted transport; a tenant's VRF spans local and cloud nodes; the compute backend creates only the underlay objects it needs (subnet attachment, a security group admitting the overlay transport and the gateway's public ports) and removes them with the node; port admission on a cloud node is the in-guest OVS of `confidential-node`, and 802.1X port activation is declared unsupported; the overlay's MTU is set from the provider's and a mismatch fails the node's readiness. Acceptances: fake seam (the backend creates and removes exactly the declared underlay objects on its fake client seam, and a node whose overlay MTU exceeds the provider's fails readiness); cloud (a local and a cloud node of one tenant VRF exchange traffic over the encrypted overlay, run only when an account and a spend ceiling are configured; with none configured the job skips and says so, neither failing nor passing).
