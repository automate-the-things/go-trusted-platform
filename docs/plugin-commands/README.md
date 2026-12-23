# Plugin commands

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A plugin extends `platformctl` with data, not code. Builds on go-quicbaas `plugin-commands`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

Render plugin command tables in `platformctl` under one fixed command group through the go-quicbaas seam (`plugin-commands`); each command calls the declared API method through the host, and no plugin binary is fetched or run on the caller's machine. The commands of the go-quicbaas plugins `quicbaas.kube` (assess, import) and `quicbaas.delivery` appear this way and no other. Depends on go-quicbaas `plugin-commands`.
