# Platform kinds

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The platform's object kinds are registered kinds, served by the host from their schemas like any other. Builds on go-quicbaas `plugin-kinds`, `native-descriptor` and `iac-contract`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

Serve the platform's object kinds through the go-quicbaas kind registry, so `platform-iac-contract` holds for them by the registry's read-back test and a kind added to the registry is tested with no new test code; each kind declares its writer class (`platform-writer-class`), and objects a reconciler creates are class `controller` with an owner reference. Depends on go-quicbaas `plugin-kinds`, `iac-contract` and `writer-class`.
