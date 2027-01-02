# Seed trust in the measurement

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The public key a node checks its seed against is measured with the node's boot. The installer signs its digest into the UKI's kernel command line, and `pkg/diskimage/measure` predicts and signs the boot reference values of an image with that command line in them: PCR 9, and PCR 4 through the digest of the UKI. An image built with another key has other values, and its event log does not match the manifest.

No node checks a seed against the measured key yet, and nothing releases or refuses a key on it. That part of the row is planned.

## The kernel parameter

`platform_seed_trust=<hash>:<hex>[,<hash>:<hex>]` (`pkg/seedtrust`)

Each entry is the digest of one key's SubjectPublicKeyInfo, SHA-384 in the images the platform builds. A hybrid seed has two keys, so two entries. The parameter stands on the command line at most once.

## Naming the key

| Where | How |
|---|---|
| A disk image | `platformctl diskimage create --seed-trust-key <file>` ([cli.md](../factory-image/cli.md#the-seed-trust-key)) |
| An installation | `seed-trust-key: <file>` in the platform config, a path the installer can read |

The file is PEM and holds one public key, or two for a hybrid seed. Only the public keys go onto the media; the key's private half is never needed.

## What is refused

Each is refused before a disk or an image is written:

- a file that cannot be read, holds no public key, or holds anything beside public keys, a private key included. The error names the file;
- a FIPS build that names no key (`ErrSeedTrustKeyRequired`). Another build without a key is made without the parameter;
- `platform_seed_trust` in the configured UKI command line: only the installer writes it;
- `diskimage create` without the flag when the platform config itself names a `seed-trust-key`: that file is not in the assemble container.

## Scope

Will build on `seed-bootstrap`. Appraisal will be go-xkms's, reached through the go-quicbaas SDK. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

See the row `seed-trust-measurement` in the [feature table of the SPEC](../SPEC.md#features).
