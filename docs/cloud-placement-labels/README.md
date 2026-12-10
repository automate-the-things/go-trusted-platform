# Cloud placement labels

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Where a cloud node runs, as endorsed labels placement can select on.

## Acceptance

A cloud node carries `infrastructure_provider`, `region`, `zone` and `instance_family` from the provider-signed identity document go-xkms verified (go-xkms `provider-placement-claims`), as class `endorsed` and apart from measured and declared attributes; placement rules select on them through the existing placement rows; a label the backend reports and the Verifier did not confirm is shown as declared and never satisfies a rule that asks for an endorsed value. Acceptance: on fake seams, a cloud node's labels from a verified identity document are `endorsed` and a placement rule on `region` selects it; a label the Verifier did not confirm is declared and is not selected by that rule.
