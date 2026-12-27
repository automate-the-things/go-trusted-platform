# Kubernetes assess

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The first step of migration. It reads and reports; it changes nothing. The engine is plugin `quicbaas.kube`'s, a sandboxed plugin of go-quicbaas in its own repository; the platform's side is showing its command. Design: [architecture](../kubernetes/architecture.md#62-assess-and-import).

## Acceptance

Assess is a command of plugin `quicbaas.kube`, an optional sandboxed plugin of go-quicbaas, which holds the engine: it classifies every object of a manifest set, a rendered chart or a live cluster as native after import, API front, full Kubernetes or unsupported, naming the field and the reason, and lists every image with whether it is signed and has provenance. With the plugin enabled for a tenant, `platformctl` shows its assess command through `plugin-commands` and prints the same report as `quicbaas`; a live cluster is read inside the plugin's sandbox, never on the caller's machine. The platform holds no assess code: the row is done when the plugin serves the command and the rule table (`pkg/kubemap`), the engine and the cluster reader (`kubernetes/`) are no longer in this repository. They leave in the change that follows the plugin serving the command, not before, and are not extended here.
