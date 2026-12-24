# Security Primitives and Policy Engine — CLI

> **Status: NORMATIVE** · Scope: `pkg/security/`, `pkg/policy/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

**One verb group reaches these packages: `platformctl vpn posture-policy`
(`list`, `get`, `set`, `delete`), which manages a tenant's stored VPN posture
policy.** Nothing else does. `pkg/cli/commands/root.go` registers no `policy`,
`opa`, `ratelimit` or `validation` group, and no command evaluates or tests a
Rego policy of this engine. The `policy` subcommands of `kms`, `tpm`, `iam` and
`sdn` manage other policies.

The reason differs per package:

- **`pkg/policy/opa`** is linked into `gatewayd` and `platformd`. The gateway's
  proxy reads its `proxy.opa` section ([engineering.md](engineering.md) §5):
  policies are files, read once at startup, so managing them is managing files,
  plus a restart. A tenant's VPN posture policy is managed with
  `platformctl vpn posture-policy` ([`docs/vpn/cli.md`](../vpn/cli.md)).
  `platformd`'s SDN port policy has no operator surface.
- **`pkg/security/ratelimit`** runs inside the webservice listeners and the
  `POST /init` budget, configured by each listener's `rate-limit:` block; its
  state is not exposed for a CLI verb to inspect. **`pkg/security/validation`**
  has no callers at all ([architecture.md](architecture.md) §3).

---

## What an operator actually does

| Task | How |
|---|---|
| Add or replace a policy | Write a `.rego` file into the configured `proxy.opa.policy-dir` and restart the gateway. A directory policy overrides an embedded one of the same file name. |
| See which policies are loaded | No CLI, no API. `OPAEngine.ListPolicies()` is in-process only. |
| Check a policy compiles | `opa` upstream tooling, or start the gateway — a policy that does not parse or compile stops it from starting. |
| Test a decision before deploying | `opa eval` upstream, against the same `.rego` file and an input document. |
| See evaluation counts | No CLI, no API. `OPAEngine.Stats()` is in-process only. |

---

## Gaps, recorded

1. **No management verbs for a running engine.** `PolicyEngine` exposes
   `LoadPolicy`, `UnloadPolicy`, `ListPolicies`, `GetPolicy`, `Reload` and
   `Evaluate`; no `platformctl` verb calls them. `platformctl vpn
   posture-policy` edits stored tenant policies, not the proxy's engine.
2. **No way to test a policy against the running engine.** `Evaluate`
   has no surface.
3. **`Reload` exists and nothing calls it.** The proxy loads its policies once at
   startup ([architecture.md](architecture.md) §5), so a policy change requires
   a gateway restart.

---

## Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/proxy/`](../proxy/) — the gateway that loads these policies
- [`docs/daemon/cli.md`](../daemon/cli.md) §2 — the persistent `platformctl` flag set
