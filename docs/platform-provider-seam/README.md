# Platform provider seam

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The provider is planned for a separate repository. The SDK clients are in `sdk/go/services`. The `TestServiceExportsStayInSDK` test checks that their exported API exposes no types from this repository outside `sdk/go`. Run it with `make test-sdk-go`.

## Scope

The SDK surface a provider will be written against. The provider will be a separate repository. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

See the row `platform-provider-seam` in the [feature table of the SPEC](../SPEC.md#features).
