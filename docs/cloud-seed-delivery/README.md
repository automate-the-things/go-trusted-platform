# Seed delivery on clouds

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

First boot of a cloud node from the same signed seed kind as every other node. The provider can read and replay user data; the row states why that is safe.

## Acceptance

A cloud node receives its signed seed through the provider's user-data or metadata channel and applies it exactly as a local node applies a seed from its first-boot medium; the seed carries certificates or signing requests and never a private key; the key the node checks the seed against is in its measured configuration (`seed-trust-measurement`), so a node given another seed fails attestation; the node blocks the metadata address for units after first boot. The seed carries a serial the Verifier checks, so a replayed older seed is refused; the delivery channel is assumed readable and replayable by the host or provider. Acceptances: fake seam (a seed delivered through each provider's channel on the fake seam is applied as from a first-boot medium, a seed signed by another key fails attestation, and a replayed older seed is refused); cloud (the same on each provider, run only when an account and a spend ceiling are configured; with none configured the job skips and says so, neither failing nor passing).
