# Declared claim schemas

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The forms in which a provider or application owner may state what cannot be verified.

## Acceptance

Ship and register the platform's declared-claim schemas (`service-providers`, `compliance`, `contact`, `data-handling`) under the platform's name, and let any account register a schema under a DNS name it has proved control of; a declaration against an unregistered schema is refused when it is attached to a manifest (go-xkms `manifest-declarations`). Acceptance: a declaration against each shipped schema is attached to a service's manifest and a declaration against an unregistered schema is refused.
