# Deployment modes

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: `platformd serve` runs the platform's services in one process, and no setting selects a mode. `platformctl service` has `list` and `status <service-type>`; it cannot start, stop or restart a service.

## Scope

Builds on `platform-services`, which is planned too. A service will be written once against the SDK client; the transport will follow the mode. Design: [architecture](../kubernetes/architecture.md#2-the-unit-model). Plan: [2987](../plans/2987.md).

## Acceptance

The requirement is row `deployment-modes` of [SPEC.md](../SPEC.md).
