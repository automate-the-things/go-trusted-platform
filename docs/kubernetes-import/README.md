# Kubernetes import

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Translates Kubernetes manifests and rendered Helm charts into the canonical native descriptor, following the mapping table. Custom resources are refused; they are served by the API front. The translation is plugin `quicbaas.kube`'s; the platform's side is showing its command. Design: [architecture](../kubernetes/architecture.md#62-assess-and-import).

## Acceptance

Import is a command of plugin `quicbaas.kube`, which holds the translation: it turns the documented kinds into native descriptors and refuses any other kind or field with a typed error naming it. With the plugin enabled for a tenant, `platformctl` shows its import command through `plugin-commands`. Import returns unsigned native descriptors; the caller reviews them, signs them and applies them with the descriptor command (`descriptor-apply`). The platform holds no import code.
