# Manifest commands

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The same from the command line.

## Acceptance

`platformctl manifest get`, `verify`, `history`, `diff`, `watch` and `policy test`, for a service, a unit instance, a node or a bundle file; `verify` runs go-xkms's verifier locally and exits non-zero on any failed check. Acceptance: `verify` on a fixture bundle with one altered claim exits non-zero and names the failed check.
