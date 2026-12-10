# Manifest service

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Keeping each service's manifest current and its history complete. The manifest schema and signature are go-xkms's (`attestation-manifest`).

## Acceptance

Keep one current attestation manifest per service: gather the layer inputs (node and boot evidence, the unit and application layers from go-quicbaas, key custody, store and secrets protection, declarations), have go-xkms assemble and sign the head, and issue a new head with the next serial on every change (a unit replaced, a kernel module loaded, a policy exception, new evidence, an endorsement or validation changing status, a declaration added or revoked) and before the current one expires; serve heads, bundles, history and a watch on the platform API; a service whose result is no longer affirming gets a head that says so. The platform's own host manifest type, its Merkle construction, its signature and its verification routes are removed in favour of this service. Acceptance: loading a kernel module on a node issues a new head for each service on it with the next serial, the previous head stays in the history, and no host manifest type or route remains in the repository.
