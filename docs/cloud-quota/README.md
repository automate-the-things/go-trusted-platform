# Provider quota and cost metadata

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

What the platform knows about a provider's limits and prices. It records; it does not bill.

## Acceptance

Before a create, a cloud backend reads the provider's quota for the requested class and size and refuses with the typed quota error when it would be exceeded; each backend exposes the operator-supplied cost metadata of its instance sizes as stated attributes; no usage record carries a price. Acceptances: fake seam (a create beyond the quota the fake seam reports is refused with the typed quota error and no call that bills is made); cloud (each backend reads its provider's quota, run only when an account and a spend ceiling are configured; with none configured the job skips and says so, neither failing nor passing).
