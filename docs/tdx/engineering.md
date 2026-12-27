# Intel TDX: engineering

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Code

| Path | Purpose |
|---|---|
| `pkg/policy/opa/policies/vm.rego` | The `confidential_vm` rule over the names in [architecture.md](architecture.md#the-confidential-vm-decision) |

The platform never verifies a TD quote itself. `pkg/arch/layerguard_test.go`
fails when a file of this module imports the `verify` or `validate` package of
`github.com/google/go-tdx-guest`.

## Policy data

A caller passes the policy data to `OPAEngine.EvaluateWithData`. The data
belongs to that evaluation alone: the engine keeps none of it, and no concurrent
or later evaluation reads it. A caller therefore passes
`confidential_platform_classes` on every evaluation; when it is left out, no
class is confidential.

## Tests

`make test-pkg PKG=./pkg/policy/opa/` runs them; they need the `opa` build tag,
which the Makefile sets. In a build without the tag every engine operation
returns `ErrOPANotBuilt`; `make test-noopa` covers that build.

| Test | Covers |
|---|---|
| `TestVMPolicy_ConfidentialFromAppraisedClass` | An appraised class in the list meets the requirement |
| `TestVMPolicy_OwnStatementIsNotConfidential` | A guest's own statement with no appraised class is a violation |
| `TestVMPolicy_UnlistedClassIsNotConfidential` | A class outside the list, an empty list and an absent list are violations |
| `TestVMPolicy_ListDecidesTheClass` | A class taken out of the list is a violation; a new class counts by its list entry, with no policy change |
| `TestVMPolicy_ClassListBelongsToItsEvaluation` | On one engine, an evaluation reads only the list it was given, also when others run at the same time |
