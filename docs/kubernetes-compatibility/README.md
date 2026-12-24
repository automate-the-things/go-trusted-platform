# Kubernetes compatibility evidence

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The evidence behind the API front's compatibility statement. The claim is the published matrix, list and counts, nothing more. The evidence jobs are plugin `quicbaas.kube`'s; the platform runs them on its own network. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Acceptance

The API-compatible front's evidence is plugin `quicbaas.kube`'s: the kind-and-field matrix (supported, supported with a stated difference, refused), the result of installing a fixed corpus of public Helm charts unmodified, and the upstream end-to-end pass list with a reason for every skipped test. The platform's side is running the same three jobs on a tenant's nodes with the platform's SDN beneath, each as a scheduled CI job, and publishing the result beside the plugin's. The evidence is the counts and the lists; it is never presented as a conformance result.
