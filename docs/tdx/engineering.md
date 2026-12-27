# Intel TDX: engineering

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Code

| Path | Purpose |
|---|---|
| `pkg/policy/opa/policies/vm.rego` | The `confidential_vm` rule over the names in [architecture.md](architecture.md#the-confidential-vm-decision) |

## Policy data

A caller passes the policy data to `OPAEngine.EvaluateWithData`. The engine
writes it to its store, where it stays for later evaluations until it is
overwritten. A caller therefore passes `confidential_platform_classes` on every
evaluation, as an empty list when no class is known, and does not leave it out.

## Tests

`make test-pkg PKG=./pkg/policy/opa/` runs them; they need the `opa` build tag,
which the Makefile sets.

| Test | Covers |
|---|---|
| `TestVMPolicy_ConfidentialFromAppraisedClass` | An appraised class in the list meets the requirement |
| `TestVMPolicy_OwnStatementIsNotConfidential` | A guest's own statement with no appraised class is a violation |
| `TestVMPolicy_UnlistedClassIsNotConfidential` | A class outside the list, an empty list and an absent list are violations |
