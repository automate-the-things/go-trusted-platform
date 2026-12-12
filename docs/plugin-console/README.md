# Plugin console

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A plugin extends the web console with a navigation entry and a panel, isolated from the console's own session. Builds on `web` and `platform-extension-points`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

Show a plugin's panel in a sandboxed frame whose session reaches only that plugin's routes: the panel is declared in the plugin manifest, served under the plugin's route namespace through the host, and given a session limited to those routes; the console's own session and every other route are unreachable from the frame, proven by a test. Providers are verified publishers. Depends on `web`, `daemon` and `platform-extension-points`.
