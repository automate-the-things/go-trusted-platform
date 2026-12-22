# Plugin console

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-19
> Conflicts with this document are defects. Fix them here first.

## Scope

A plugin extends the web console with a navigation entry and a front end of its own, isolated from the console's own session. The front end is the plugin's own web application, shown in a sandboxed frame; the frame, the bridge and the session token are go-quicbaas `plugin-ui`. Builds on `web` and `platform-extension-points`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

Show a plugin's front end in the platform console in a sandboxed frame, through the go-quicbaas seam (`plugin-ui`): the plugin ships its own web application in its signed package, the host serves it from an origin of the plugin's own, and the console frames it, exchanges only the fixed bridge messages with it and sends its design tokens. The frame's calls carry a short-lived token scoped to the plugin's grant and the signed-in user; the console's own session and every other route are unreachable from the frame, proven by a test. The console's chrome, the catalog, every permission prompt and the confirmation of a destructive call are the console's own screens. The platform holds no bridge, token or serving rule of its own; they are the go-quicbaas extension host contract. Providers are verified publishers. Depends on `web`, `daemon`, `platform-extension-points` and go-quicbaas `plugin-ui`.
