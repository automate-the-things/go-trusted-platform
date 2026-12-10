# Manifest for Pods

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The manifest and its policy for workloads deployed through the Kubernetes surfaces.

## Acceptance

Behind the `kubernetes` build tag. A Pod's manifest is its unit's: the same document under the same identity on every tier; a namespace or Pod annotation names a manifest policy for placement and calls, the Pod carries the digest of its current head as an annotation, and a Pod that no node satisfies is unschedulable with the failed predicate as the reason. Acceptance: a Pod whose annotated policy no node satisfies stays unschedulable with the failed predicate as its reason, and a scheduled Pod's head digest annotation equals its unit's current head.
