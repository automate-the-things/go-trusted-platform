# Kubernetes assess

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Scope

The first step of migration: `platformctl kube assess` reads Kubernetes objects and reports how each one maps to the platform. It reads and reports; it changes nothing. Design: [architecture](../kubernetes/architecture.md#62-assess-and-import). Implementation: [engineering](engineering.md).

## Use

```bash
platformctl kube assess app.yaml            # a manifest file
platformctl kube assess manifests/          # a directory of manifests
helm template my-chart | platformctl kube assess -
platformctl kube assess --kubeconfig ~/.kube/config --namespace web   # a live cluster
```

Every object is classified as `native`, `api-front`, `full-kubernetes` or `unsupported`, with the field and the reason. The report uses the format of the global `--output` flag. `--fail-on <class>` also makes the command exit non-zero when an object is of that class or worse.

A live cluster is read by a separate program, `platformctl-kube-reader` (module `kubernetes/`), so `platformctl` links no Kubernetes module. `platformctl` takes the reader from `--reader`, then `$PLATFORMCTL_KUBE_READER`, then its own directory, then `PATH`. The reader runs on the machine that runs `platformctl`, with the access of the kubeconfig (`--kube-context` selects a context). It reads Secrets as metadata only, and a resource it may not list is an error.

The command is part of builds with the `kubernetes` tag, which is on by default. Without the tag it fails with `ErrNotBuilt`.

## Acceptance

- Every object of the input has a class, and every finding that is not `native` names its field and reason.
- An input that cannot be read in full is an error, not a partial report.
- Today the classes come from one rule table, `pkg/kubemap`. The row is done when plugin `quicbaas.kube` serves the command and the rule table, the engine and the cluster reader (`kubernetes/`) have left this repository; see row `kubernetes-assess` of [SPEC.md](../SPEC.md).
