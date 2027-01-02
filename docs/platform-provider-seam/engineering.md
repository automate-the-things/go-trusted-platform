# Platform provider seam: what the provider is built against

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-26
> Conflicts with this document are defects. Fix them here first.

Planned, not built. The provider, `terraform-provider-trustedplatform`, has no repository yet. Until it has one, this page holds its SPEC rows, so the seam is built against the provider that will consume it. The repository is created when the platform's part is built: when the rows `platform-iac-contract` and `platform-kinds` are in progress and terraform-provider-quicbaas has released `providerkit`. When the repository exists, the rows of section 2 move to its `docs/SPEC.md` unchanged and section 2 becomes one line naming it.

## 1. What the seam serves

The provider reaches the platform through `sdk/go` and nothing else of this repository.

| The provider needs | Served by |
|---|---|
| Every platform object kind: create, read of every settable field, update or a declared replace-only field, delete, lookup by a stable client-chosen name, import | `platform-iac-contract` |
| The writer-class record of an object and the typed refusal of a write from another class, as types a consumer of `sdk/go` can match | `platform-writer-class` |
| The published schema of each kind, so a kind is typed with no provider code of its own | `platform-kinds` |
| The platform's status, as a data source | the status client in `sdk/go` |

The seam serves no call that applies a workload descriptor, returns a secret value or returns key material.

## 2. The provider's rows

Kept here until the provider's repository exists. Every row is in Dev complete scope.

| Feature | Status | Requirements | Detail |
|---|---|---|---|
| provider | planned | The provider configures from a platform endpoint, a CA pin and either a client certificate with its key or a token, through `providerkit`, and refuses to configure without the CA pin. The connection is TLS 1.3 only. The provider fixes no algorithm: the pin names its digest, and key and signature classes are what the deployment's algorithm policy admits (go-xkms `docs/crypto-agility/engineering.md`). It imports only the go-trusted-platform public SDK, `providerkit` from terraform-provider-quicbaas, the plugin framework and the standard library, which an architecture test enforces. It builds in the project's one devcontainer with the pinned OpenTofu binary. Platform kinds served through the kind registry are managed by the `providerkit` generic resource. Seam: go-trusted-platform `platform-provider-seam`. | none |
| platform-resources | planned | One resource per platform object kind that go-trusted-platform `platform-iac-contract` lists, named `trustedplatform_` followed by the kind's registered name, each with create, read of every settable field, update or a declared replace-only field, delete and import by its stable client-chosen name. A data source returns the platform's status. A kind that row does not list has no resource here. Seams: go-trusted-platform `platform-iac-contract`, `platform-writer-class` and `platform-kinds`. | none |
| node-pool | planned | The provider has a resource and a data source for a node pool (the cloud account it names, compute backend, confidential class, size, count, zones), with read of every settable field, lookup by name and import. The resource never creates a cloud object itself: the platform does, through its compute seam. The cloud account is a go-quicbaas kind and a resource of terraform-provider-quicbaas, not of this provider. Seams: go-trusted-platform `platform-iac-contract` and `compute-provider-instances`. | none |
| gates | planned | Against a platform started from its node image and a signed seed, CI passes on every pull request: apply; a plan with no changes; an import round trip for every resource; destroy then apply; data wiped then apply with the same outputs; a delete of a seed-written object is refused; all inside the pull-request time budget. The harness is `providerkit`'s. | none |
| sdk-contract | planned | The build fails when a go-trusted-platform SDK request or response type used by a resource has a field that is neither mapped to an attribute nor listed as deliberately ignored. | none |
| public-surface-stability | planned | Every public surface is listed with its version: the provider's registry address, the provider configuration schema, each resource and data-source schema with its schema version, and the import identifier of each resource. Until the production release of the platform's version 1 any surface may change, in a release candidate too, with no compatibility or migration code. From that release: no removal or incompatible change within a major version, additive change only, a state upgrader for every schema version change, a deprecation period stated in the release notes, and an upgrade from the previous release's state tested in CI. Guards, each failing the build on an incompatible change: a schema snapshot diff, a state file written by the previous release applied with an empty plan, and the gates. | none |

## 3. Boundaries of the provider

- It imports go-trusted-platform `sdk/go` at a release tag and `providerkit`; the direction is the SDK layering, and `providerkit` imports nothing of this provider.
- No resource applies a workload descriptor: provider state would be a second, unsigned record of desired state.
- No secret value and no key material is an argument or reaches state.
- It writes and deletes only objects of writer class `api`, and nothing the seed owns.
- It chooses no algorithm: a managed object's algorithm identifier is a read-back field of what the platform negotiated.
- State is encrypted on the client always.
- A resource is named after the kind it manages and an attribute after the SDK field it maps, in snake case; the provider invents no name.
- Its licence is that of the SDK it imports: `AGPL-3.0-only`, or a commercial licence.
- Its address in the OpenTofu registry is `automate-the-things/trustedplatform`: the namespace is the company's GitHub organization, as for terraform-provider-quicbaas (`automate-the-things/quicbaas`). A user writes the address in every configuration, so it never changes after the first publication (the project owner's decision, company ruling 2379).
- It is published there, from a public repository, with the first release candidate. No earlier release is published. The schemas may still change until the production release of version 1 (the project owner's decision, company ruling 2382); the address stays as first published.
- A release carries the OpenPGP signature the registry checks, which is classical and shown as classical (go-xkms `docs/crypto-agility/engineering.md`, section 2). The project's own signature, hybrid by default (go-xkms `release-statement`), and the SBOM ship beside it.
- The key of the registry's signature is the provider's own, signs nothing else and can be replaced.

## 4. What is not this provider's

| Subject | Whose |
|---|---|
| A cloud account | go-quicbaas kind `cloud-accounts`; a resource of terraform-provider-quicbaas |
| The first nodes of a cluster | the host stack: the go-quicbaas `node` module with a stock provider, or `platformctl bootstrap` on bare metal |
| Workloads | the signed native descriptor (`descriptor-apply`) |
| Onboarding a hosting provider's nodes onto the peer-to-peer network | that network's project |
