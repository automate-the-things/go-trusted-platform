# Manifest endpoint

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Where a consumer reads and challenges a service's manifest. The application serves nothing and changes nothing. Operator and auditor reads by node or unit instance are `attestation-api`.

## Acceptance

The proxy in front of every workload serves the service's manifest head at `/.well-known/attestation-manifest`, its bundle, and a challenge that returns fresh evidence bound to the caller's nonce, the serving key and the TLS session (go-xkms `manifest-session-binding`), with a `Link` header on every response; a read performs no hardware operation and is cacheable by its digest; challenges are batched per window and rate limited per identity; claims are disclosed by level per go-xkms `manifest-disclosure`, and the `customer` level is decided by the provider's node from the requester's verified identity and the provider's customer record; the proxy and every component that sees the service's plaintext are listed in the head's serving path with their own unit layers. On a confidential node the endpoint is served by a proxy unit inside the tenant's boundary. The bundle is the format of go-xkms `manifest-bundle-verifier`, the same as `attestation-api`'s. Acceptance: a read of the path on any route returns the head without reaching the backend, and a challenge returns evidence that go-xkms's verifier accepts as bound to the caller's nonce and TLS session.
