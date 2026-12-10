# Node image reference values

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

What a node image is expected to measure as, published by the build that made it, for every image format and confidential class.

## Acceptance

Every node image release publishes, from the build that produced it, signed reference values for its firmware payload, unified kernel image, kernel, command line, initrd, root hash, kernel modules, IMA policy, node agent and supervisor, the signer of the unified kernel image's signed PCR policy, and for each confidential class the launch measurement computed from the build (`measured-direct-boot`), per provider image format (`cloud-node-image`), with its build provenance and SBOM, to go-xkms's reference-values store; a node running a release with no published reference values appraises as not affirming. For a platform-built image the trust-on-first-use PCR baseline is not captured; a node of a platform image with no published reference values is refused. Acceptance: a node booted from a release build appraises as affirming against the values that build published, and a node of a platform image whose values were not published is refused.
