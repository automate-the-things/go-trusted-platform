# Platform kinds

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today no platform object is a registered kind. Each service has its own messages, handlers and store.

## Scope

The platform's object kinds will be registered kinds, served by the host from their schemas like any other. Will build on go-quicbaas `plugin-kinds`, `iac-contract` and `writer-class`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

See the row `platform-kinds` in the [feature table of the SPEC](../SPEC.md#features).
