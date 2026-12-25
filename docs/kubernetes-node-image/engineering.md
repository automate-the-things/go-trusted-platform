# Kubernetes node image: engineering

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Feature: [architecture](architecture.md). Design: [Kubernetes architecture](../kubernetes/architecture.md#64-full-kubernetes). Plan: [#2971](../plans/2971.md).

## The recipes

`pkg/nodeimage` holds one `Recipe` per supported Kubernetes minor (`recipe.go`): the minor, the upstream kubelet release, the URL and SHA-256 of the kubelet binary for each architecture (`amd64`, `arm64`), and whether the minor serves the stable pod certificate API. A recipe is data only; reading one fetches nothing. `Recipes()` returns all of them, the oldest minor first, and `Lookup(minor)` returns one, or a `MinorError` that names the supported minors.

| Minor | Kubelet | Pod certificates |
|---|---|---|
| 1.36 | v1.36.8 | no |
| 1.37 | v1.37.4 | yes |
| 1.38 | v1.38.0 | yes |

"Pod certificates" is `PodCertificateRequest` in `certificates.k8s.io/v1`, which upstream's API types carry from 1.37.

## The minor rule

`Recipes` and `Lookup` check the table on each call and return a `RecipeError` when it breaks the rule, so a table that breaks it serves no recipe:

- one to three minors, consecutive, the oldest first;
- none older than 1.36 (`OldestMinor`);
- a kubelet version that is a release of the recipe's minor, no pre-release;
- exactly one artifact per architecture, with a SHA-256 of 64 lower-case hexadecimal digits and the `dl.k8s.io` URL of that kubelet release and architecture.

The rule cannot tell that the table holds the newest upstream minors: no offline test can.

## Changing a recipe

A new patch release changes the version and both digests of its recipe; a new minor adds a recipe and removes the oldest, so the table stays at three. Take each digest from the binary itself (`sha256sum`) and compare it with the `.sha256` file upstream publishes beside it. Update the table above in the same commit.

## The build tag

The recipes are compiled only under the shared `kubernetes` build tag. Without it `Recipes` and `Lookup` return `ErrNotBuilt` (`stub.go`); the types, the errors and `ParseMinor` are the same in both tag states. `make test-nokubernetes` runs the package without the tag.
