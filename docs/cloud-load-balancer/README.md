# Provider load balancers and public addresses

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A provider-neutral seam for the public entry in front of gatewayd. Local stays gatewayd's own virtual address. TLS is never terminated at a provider.

## Acceptance

A load-balancer backend (local: gatewayd's own; AWS, GCP, Azure behind one tag each) allocates a public address and a pass-through layer-4 balancer in front of the gateway nodes of a service, preserves the client address, and is removed with the service; a backend that would terminate TLS is refused. Acceptances: fake seam (the backends pass one exported conformance suite, the local backend in full and each cloud backend on its fake client seam, in CI on every pull request, and a backend configured to terminate TLS is refused); cloud (the suite on each provider, run only when an account and a spend ceiling are configured; with none configured the job skips and says so, neither failing nor passing).
