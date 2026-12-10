# Manifest in the console

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Reading, comparing and verifying manifests, with the kind of proof always in view.

## Acceptance

Show a service's manifest layer by layer with every value beside its class and proof, the generated trust-boundary statement, the change history between serials, and declared claims in their own section under the declarant's name; show a node's Secure Boot state and authorities, and its IMA list summary with loaded modules, from the appraised claims; run the verifier in the browser session against the bundle and show which checks and which session binding it performed. The existing attestation manifest, verdict and verify pages are re-based on this view. No view renders a declared or endorsed value in a list of measured ones. Acceptance: a console test renders a fixture manifest and finds every value beside its class, the Secure Boot and IMA summaries from the appraised claims, and no declared or endorsed value in a list of measured ones.
