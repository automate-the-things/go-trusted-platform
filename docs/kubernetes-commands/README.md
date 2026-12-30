# Kubernetes commands

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Planned, built in part. The `platformctl kube` group exists today with these verbs:

| Verb | With the `kubernetes` tag | Without it |
|------|---------------------------|------------|
| `assess [manifest\|dir\|-]...` | works | `ErrNotBuilt` |
| `import [manifest\|dir\|-]...` | reads and checks its input, then `NotShippedError` naming `kubernetes-import` | `ErrNotBuilt` |
| `cluster create\|scale\|delete <name>` | `NotShippedError` naming `kubernetes-cluster` | `ErrNotBuilt` |

## Scope

The command group that will carry `kubernetes-cluster` alone. Assess and import will be commands of plugin `quicbaas.kube` (`kubernetes-assess`, `kubernetes-import`) and will leave the group. `platformctl apply`, `diff` and `apply --prune` will be the go-quicbaas descriptor command (`descriptor-apply`), not part of the group. Design: [architecture](../kubernetes/architecture.md#10-the-kubernetes-build-tag).

## Acceptance

The requirement is row `kubernetes-commands` of [SPEC.md](../SPEC.md).

## Design

- **Ownership.** The manifest reader, the live-cluster reader and the assess engine (`pkg/kubemap`) described below will be plugin `quicbaas.kube`'s, which is not in this repository. They stay here until the plugin serves the assess and import commands, are not extended here, and leave in the change that follows; the group will then serve `kube cluster` alone.
- **The group** is `pkg/cli/commands/kube`, registered on the root command in both tag states (`pkg/cli/commands/root_kube.go`). Under `!kubernetes` `NewCommand` returns a stub whose every invocation fails with `kube.ErrNotBuilt`, which names the tag and how to rebuild. The Makefile sets the tag through `WITH_KUBERNETES` (default 1, the server build); `gatewayd` never carries it.
- **Manifests and rendered charts** (files, directories walked for `.yaml`, `.yml` and `.json`, or `-` for standard input; `helm template` output is such a stream) are decoded as plain YAML or JSON documents into `kube.Object` (apiVersion, kind, namespace, name and the whole document). A list envelope is flattened into its items: `v1` `List`, the typed list of a built-in kind, or a list kind declared by a CustomResourceDefinition in the same stream. Any other kind whose name ends in `List` is an ordinary object. Empty documents are skipped; a document without `apiVersion` or without `kind` is refused with a `ManifestError` naming the source and document. With no path and no `--kubeconfig` the verb fails with `ErrNoInput`; with both, it reads the paths and then the cluster.
- **A live cluster** (`--kubeconfig`, `--kube-context`, `--namespace`) is read by the reader program `platformctl-kube-reader`, a separate binary from the nested module `kubernetes/` (the only code that links client-go). `platformctl` finds it at `--reader`, then `$PLATFORMCTL_KUBE_READER`, then next to `platformctl`, then on `PATH`, fails with `ErrReaderNotFound` when there is none, and runs `platformctl-kube-reader read --kubeconfig <path> [--context <name>] [--namespace <ns>]`. The reader lists every listable top-level resource except events and component statuses, only the namespaced ones when a namespace is given, and writes the objects to standard output as a JSON document stream. Secrets are read as metadata only (`PartialObjectMetadata`: name, namespace, labels, annotations, never `data`), and their `kubectl.kubernetes.io/last-applied-configuration` annotation and managed fields are dropped before anything is written, because that annotation can hold the applied data. The reader never asks for `data`. The kubeconfig still needs the `list` verb on Secrets: Kubernetes RBAC has no metadata-only verb, so a role that may list Secrets may also read their data, and the reader is what keeps to metadata. An API group whose discovery fails, or a list the kubeconfig may not make, fails the read: a partial cluster is never assessed as whole. A non-zero exit becomes a `ReaderError` carrying the reader's standard error. `make build-kube-reader` builds it next to `platformctl`.
- **The engines** are their own rows. `kube assess` and `kube import` read and check their input. `kube assess` then classifies the objects and reports ([kubernetes-assess](../kubernetes-assess/engineering.md#the-report)); `kube import` stops with a `NotShippedError` naming `kubernetes-import`. `kube cluster` reads nothing and stops with a `NotShippedError` naming `kubernetes-cluster`.
- **Proof.** `TestNoKubernetesModuleInEitherTagState` lists the dependencies of every binary under `cmd/` with the server tag set, with and without `kubernetes`. It fails on any `k8s.io` module, and on the virtual-kubelet, controller-runtime, apiserver-network-proxy, etcd server and Container Storage Interface modules. `make test` runs the tagged group, then `make test-nokubernetes` (the stub), and `make test-kube-reader` and `make test-kube-csi` (the nested module without and with the tag).
