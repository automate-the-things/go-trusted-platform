# Core build profile

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A `platformd` built from the core tag set only, for the smallest node and for testing the core alone.

## Acceptance

`make build-core` builds `platformd` with only the core tag set; a buildgate test starts it and finds every non-core surface absent with a typed error; the default release build is unchanged.
