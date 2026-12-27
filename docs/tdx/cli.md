# Intel TDX: CLI

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

There is no TDX command yet, and no `platformctl` verb evaluates the `vm`
policy: `platformctl iam policy test` evaluates a tenant's IAM policies only. To
try the `vm` policy, use upstream `opa eval` as [user.md](user.md) shows.
