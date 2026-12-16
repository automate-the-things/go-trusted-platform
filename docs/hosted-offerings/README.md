# Hosted offerings

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A consumer uses a managed service that runs on a provider's confidential nodes, and trusts the evidence, not the operator. Builds on `workload-host-role`, `confidential-node`, `attestation-api` and `cross-provider-placement`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

Consume a provider's offering as a published service only after the consumer's Verifier affirms the provider node and the offering's launch measurement; key release is bound to both. The offering runs in the `confidential-vm` isolation class on nodes that hold the workload-host role, is identified by its service identity with its evidence bundle (`attestation-api`), is reached through the service registry's published scope and `anycast-ingress`, is placed by `cross-provider-placement`, and reports its usage dimensions in `signed-usage-records`. Depends on `workload-host-role`, `confidential-node`, `attested-capability-records`, `anycast-ingress` and go-xkms `attested-key-release` and `confidential-vm-appraisal`; a confidential VM of an attested class, a local guest or a cloud instance, is a dependency.
