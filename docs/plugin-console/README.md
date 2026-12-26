# Plugin console

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today no code on main serves or frames a plugin's front end. The console's sources are in the trusted-platform-console repository; this repository holds the server that can serve the built console (`WebServerV1` in `pkg/webservice`).

## Scope

A plugin will extend the web console with a navigation entry and a front end of its own, isolated from the console's own session. The front end will be the plugin's own web application, shown in a sandboxed frame; the frame, the bridge and the session token are go-quicbaas `plugin-ui`. Will build on `web`, `daemon` and `platform-extension-points`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

See the row `plugin-console` in the [feature table of the SPEC](../SPEC.md#features).
