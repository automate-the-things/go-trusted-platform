# Service slices

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Each platform service outside the core in its own package tree and module, so it builds, tests and later ships apart (`platform-services`).

## Acceptance

Each platform service outside the core lives in one package tree and registers through its own module; `pkg/api/daemon` holds no service's handlers; an architecture test enforces both. First slice of `platform-services`.
