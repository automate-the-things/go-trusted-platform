# Platform services

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Builds on go-quicbaas `unit-supervision`, `unit-process-class`, `static-units` and `system-units`. The gateway's services are the first (`gateway-supervisor`). Design: [architecture](../kubernetes/architecture.md#2-the-unit-model).

## Acceptance

Every platform service outside the core (the node agent, the store, key release and identity issuance, the service-plane controller and its authorizing API) is a system-tenant unit with its own identity and role; each stops, starts and restarts without restarting any other, proven by a test that restarts every service in turn under load; `platformctl service start`, `stop` and `restart` drive the go-quicbaas unit verbs. Each platform service outside the core ships a plugin manifest (go-quicbaas `docs/plugin-manifest/engineering.md`) with the first-party publisher, holds only its grant, and calls the host under its own principal in every deployment mode; no service takes an in-process handle on another. Services are built slice by slice (`service-slices`); a slice moves to its own plugin repository only after the platform's API is on the module seam (`daemon`) and go-quicbaas `plugin-host` serves its surface.
