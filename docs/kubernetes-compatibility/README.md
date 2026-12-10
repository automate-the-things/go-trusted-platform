# Kubernetes compatibility evidence

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The evidence behind the API front's compatibility statement. The claim is the published matrix, list and counts, nothing more. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Acceptance

Publish the API-compatible front's evidence: the kind-and-field matrix (supported, supported with a stated difference, refused), the result of installing a fixed corpus of public Helm charts unmodified, and the upstream end-to-end pass list with a reason for every skipped test, each produced by a scheduled CI job. The evidence is the counts and the lists; it is never presented as a conformance result.
