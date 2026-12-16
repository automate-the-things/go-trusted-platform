# Deployment modes

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Builds on `platform-services`. A service is written once against the SDK client; the transport follows the mode. Design: [architecture](../kubernetes/architecture.md#2-the-unit-model).

## Acceptance

One configuration selects a node's mode: all-in-one (one binary, services as in-process modules, no independent restart), split (the same multi-call binary run once per service under the node agent) or units (each service a signed image run as a container unit); each service has one unit manifest for all three, and the release suite passes in all three.
