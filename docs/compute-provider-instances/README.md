# Several compute backends in one deployment

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

One deployment running local and cloud backends and several regions together, each backend named.

## Acceptance

A deployment configures any number of named compute backends, each naming a backend type and a provider account (go-quicbaas `cloud-accounts`); every instance records the backend that owns it; create, list and every other call take or return that name on every transport, in `sdk/go` and in `platformctl`; an unknown name is refused with a typed error; removing a backend that still owns instances is refused. Acceptance: a deployment with two local backends and one cloud backend on its fake seam creates and lists instances on each by name, refuses an unknown name and refuses to remove a backend that owns an instance.
