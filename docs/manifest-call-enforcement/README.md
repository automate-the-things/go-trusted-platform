# Call enforcement

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Refusing to talk to a service whose live manifest fails the caller's policy.

## Acceptance

Before a workload's first connection to a service identity, and on every new head of that service, the caller's node verifies the head, evaluates the caller's manifest policy (go-quicbaas `manifest-call-policy`) and checks that the peer's TLS key is a serving key of the head; a failure refuses the connection with a typed error naming the predicate; when a service's new head fails the caller's policy, open connections to it are closed; the same check applies to inbound callers when the service requires one; every refusal is an audit record. Acceptance: a caller whose policy the service's new head fails has its open connection closed and its next connection refused with the typed error naming the predicate, and an audit record is written for each.
