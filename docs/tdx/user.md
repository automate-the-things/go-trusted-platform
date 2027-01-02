# Intel TDX: user guide

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2027-01-01
> Conflicts with this document are defects. Fix them here first.

TDX guests cannot be launched yet. What you can use today is the `vm` policy's
rule for confidential VMs, for example when you write an override of `vm.rego`
([security user guide](../security/user.md)).

The policy reads the class the verifier appraised, not what the VM says about
itself. To see its answer:

```bash
cat > input.json <<'JSON'
{"vm_id": "vm-1", "vm_name": "guest", "appraised_platform_class": "tdx", "verifier_result": {"verified": true}}
JSON
cat > data.json <<'JSON'
{"require_confidential_vm": true, "confidential_platform_classes": ["sev-snp", "tdx"]}
JSON
opa eval -d pkg/policy/opa/policies/vm.rego -d data.json -i input.json 'data.attestation.vm.violations'
```

`verifier_result` is the Verifier's result on the VM's evidence; without it the
set holds `No result of the Verifier provided`.

The result is an empty set. Remove `appraised_platform_class`, or take `tdx` out
of the list, and it holds
`Confidential VM (SEV/TDX) is required but not enabled`. Adding
`"tdx_enabled": true` to the input changes nothing.
