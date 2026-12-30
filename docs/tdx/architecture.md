# Intel TDX: architecture

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The row is in progress ([SPEC](../SPEC.md)). What exists today is the policy input
contract below; launch, appraisal and the runtime register are not built.

## Scope

A confidential-VM hardware class beside SEV-SNP (`sev-snp`, also planned), to be accepted on a confidential VM of the class, which may be a cloud instance. Design: [architecture](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default).

## Roles

| Role | Owner |
|---|---|
| Appraise the TD quote and name the platform class | go-xkms, reached through the go-quicbaas SDK |
| Extend the TDX runtime register | go-quicbaas `measurement-register` |
| Launch the guest, label the node, evaluate the evidence policy | this repository |

This repository never verifies a TD quote itself: a test
(`pkg/arch/layerguard_test.go`) refuses a direct import of the TD quote
verification packages.

## The confidential-VM decision

The `vm` evidence policy (`pkg/policy/opa/policies/vm.rego`) treats a VM as
confidential only from the platform class the verifier appraised.

| Name | Meaning |
|---|---|
| `input.appraised_platform_class` | The class in the verifier's appraisal result. Absent when nothing was appraised. |
| `data.confidential_platform_classes` | The list of classes that count as confidential. |
| `data.require_confidential_vm` | When `true`, a VM that is not confidential is a violation. |

- The guest's own statement is never read: a guest that sets `tdx_enabled`,
  `sev_enabled` or a class of its own is not confidential by it.
- A class outside the list is not confidential. An empty or absent list makes
  no class confidential, so a missing registry fails closed.
- The policy names no class, so a new hardware class is a new list entry and no
  policy change.
- The requirement is reported in `violations`. The policy's `allow` rule does
  not include it, so a caller that enforces the requirement reads `violations`.

No code in this repository builds this input yet, so no running service
evaluates the requirement.

## Acceptance

See the row `tdx` in the [feature table of the SPEC](../SPEC.md#features).
