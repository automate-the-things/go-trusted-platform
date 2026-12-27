# Platform services

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today the platform's services run inside the platformd process, and `platformctl service` has only `list` and `status` (`NewServiceCommand` in `pkg/cli/commands/service.go`): no start, stop or restart. gatewayd is a separate daemon that can run each of its services as a child process under a supervisor of its own (`pkg/sdn/gateway/process`).

## Scope

Will build on go-quicbaas `unit-supervision`, `unit-process-class`, `static-units` and `system-units`. The gateway's services will be the first (`gateway-supervisor`). Design: [architecture](../kubernetes/architecture.md#2-the-unit-model). Plan: [2986](../plans/2986.md).

## Acceptance

See the row `platform-services` in the [feature table of the SPEC](../SPEC.md#features).
