# Node image per provider

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The signed node image as each provider's image type. One recipe; this row adds the artefacts and the statement of what binds each to the evidence. Publication of reference values is `node-image-reference-values`.

## Acceptance

The signed node-image recipe produces one artefact per provider image format (AWS, GCP, Azure) beside the local one, registered through the compute backend; its reference values, per image, provider and confidential class, with the provider's firmware measurement taken from a named endorsement source, are published by `node-image-reference-values`; for each class the folder states what binds the image to the hardware evidence, and a class whose binding rests on a provider vTPM is labelled so in the node's capability record. A node of an unregistered image is released no key. Acceptances: fake seam (each artefact is built and registered on its backend's fake client seam in CI, and a node reporting an unregistered image is released no key); cloud (a node of each artefact boots on its provider, appraises against the published values and is released a key, run only when an account and a spend ceiling are configured; with none configured the job skips and says so, neither failing nor passing).
