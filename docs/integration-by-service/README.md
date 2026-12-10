# Integration tests by service

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Integration legs selected and compiled per service, so a change pays only for the legs it touches.

## Acceptance

Integration legs are selected by service and their test binaries compiled per leg; a `ci:full` pull request that changes one service runs that service's leg and the core leg; the merge group runs every leg. Acceptance: a pull request changing one service compiles and runs only that service's leg and the core leg, and the merge group runs every leg.
