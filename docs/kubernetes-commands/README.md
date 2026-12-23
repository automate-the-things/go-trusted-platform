# Kubernetes commands

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The command group that carries `kubernetes-assess`, `kubernetes-import` and `kubernetes-cluster`. `platformctl apply`, `diff` and `apply --prune` are not part of it (`descriptor-apply`). Design: [architecture](../kubernetes/architecture.md#10-the-kubernetes-build-tag).

## Acceptance

Serve `platformctl kube` (assess, import, cluster) as one command group compiled only under the shared `kubernetes` build tag; without the tag the group is a stub that returns a descriptive error. The group reads manifests and rendered charts without linking a Kubernetes module, and reads a live cluster through a separate binary that `platformctl` invokes as a plugin, so `platformctl` and `platformd` link no `k8s.io` module in either tag state.

## Design

- **The group** is `pkg/cli/commands/kube`, registered on the root command in both tag states (`pkg/cli/commands/root_kube.go`). Under `kubernetes` it serves `kube assess`, `kube import` and `kube cluster create|scale|delete`; under `!kubernetes` `NewCommand` returns a stub whose every invocation fails with `kube.ErrNotBuilt`, which names the tag and how to rebuild. The Makefile sets the tag through `WITH_KUBERNETES` (default 1, the server build); `gatewayd` never carries it.
- **Manifests and rendered charts** (files, directories walked for `.yaml`, `.yml` and `.json`, or `-` for standard input; `helm template` output is such a stream) are decoded as plain YAML or JSON documents into `kube.Object` (apiVersion, kind, namespace, name and the whole document). A `*List` document is flattened into its items; a document without `apiVersion` and `kind` is refused with a `ManifestError` naming the source and document.
- **A live cluster** (`--kubeconfig`, `--kube-context`, `--namespace`) is read by the reader plugin `platformctl-kube-reader`, a separate binary from the nested module `kubernetes/` (the only code that links client-go). `platformctl` finds it at `--reader`, then `$PLATFORMCTL_KUBE_READER`, then next to `platformctl`, then on `PATH`, and runs `platformctl-kube-reader read --kubeconfig <path> [--context <name>] [--namespace <ns>]`. The plugin lists every listable top-level resource (not events) and writes the objects to standard output as a JSON document stream. Secrets are read as metadata only (`PartialObjectMetadata`: name, namespace, labels, annotations, never `data`), and the `kubectl.kubernetes.io/last-applied-configuration` annotation is dropped, so no Secret value reaches the reader or its output. The kubeconfig still needs the `list` verb on Secrets: Kubernetes RBAC has no metadata-only verb, so a role that may list Secrets may also read their data, and the reader is what keeps to metadata. An API group whose discovery fails, or a list the kubeconfig may not make, fails the read: a partial cluster is never assessed as whole. A non-zero exit becomes a `ReaderError` carrying the plugin's standard error. `make build-kube-reader` builds it next to `platformctl`.
- **The engines** are their own rows: `kube assess` and `kube import` read and validate their input, then hand the objects to the `kubernetes-assess` and `kubernetes-import` engines; `kube cluster` is `kubernetes-cluster`. The assess engine classifies and reports ([kubernetes-assess](../kubernetes-assess/engineering.md#the-report)); until a row ships its verb stops with a `NotShippedError` naming it.
- **Proof.** `TestNoKubernetesModuleInEitherTagState` lists the dependencies of `./cmd/platformctl` and `./cmd/platformd` with the server tag set, with and without `kubernetes`, and fails on any `k8s.io/` module. `make test` runs the tagged group, then `make test-nokubernetes` (the stub) and `make test-kube-reader` (the nested module).
