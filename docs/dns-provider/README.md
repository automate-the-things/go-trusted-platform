# DNS record providers

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Publishing the platform's public names where a provider hosts the parent zone. Authoritative DNS inside the platform is unchanged; ACME DNS-01 stays go-xkms's.

## Acceptance

A record-provider seam publishes delegation, address and DNSSEC delegation-signer records for the platform's zones to an external zone: local (the platform's own server), AWS, GCP and Azure behind one tag each; records are created and removed by watch of the platform's zones, never by hand. Acceptances: fake seam (the backends pass one exported conformance suite, the local backend in full and each cloud backend on its fake client seam, in CI on every pull request); cloud (the suite on each provider, run only when an account and a spend ceiling are configured; with none configured the job skips and says so, neither failing nor passing).
