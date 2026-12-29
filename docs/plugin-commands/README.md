# Plugin commands

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today `platformctl` has only the commands compiled into it, and no code reads a command table from a plugin.

## Scope

A plugin will extend `platformctl` with data, not code. Will build on go-quicbaas `plugin-commands`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

See the row `plugin-commands` in the [feature table of the SPEC](../SPEC.md#features).
