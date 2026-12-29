# Kubernetes node image: engineering

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Feature: [architecture](architecture.md). Design: [Kubernetes architecture](../kubernetes/architecture.md#64-full-kubernetes). Plan: [#2971](../plans/2971.md).

## The recipes

`pkg/nodeimage` holds one `Recipe` per supported Kubernetes minor (`recipe.go`): the minor, the upstream kubelet release, the URL and SHA-256 of the kubelet binary for each architecture (`amd64`, `arm64`), and whether the minor serves the stable pod certificate API. A recipe is data only; reading one fetches nothing. `Recipes()` returns all of them, the oldest minor first, and `Lookup(minor)` returns one, or a `MinorError` that names the supported minors.

| Minor | Kubelet | Pod certificates |
|---|---|---|
| 1.36 | v1.36.8 | no |
| 1.37 | v1.37.4 | yes |
| 1.38 | v1.38.0 | yes |

"Pod certificates" is `PodCertificateRequest` in `certificates.k8s.io/v1`, which upstream's API types carry from 1.37.

## The minor rule

`Recipes` and `Lookup` check the table on each call and return a `RecipeError` when it breaks the rule, so a table that breaks it serves no recipe:

- one to three minors, consecutive, the oldest first;
- none older than 1.36 (`OldestMinor`);
- a kubelet version that is a release of the recipe's minor, no pre-release;
- exactly one artifact per architecture, with a SHA-256 of 64 lower-case hexadecimal digits and the `dl.k8s.io` URL of that kubelet release and architecture.

The rule cannot tell that the table holds the newest upstream minors: no offline test can.

## Changing a recipe

A new patch release changes the version and both digests of its recipe; a new minor adds a recipe and removes the oldest, so the table stays at three. Take each digest from the binary itself (`sha256sum`) and compare it with the `.sha256` file upstream publishes beside it. Update the table above in the same commit.

## The kubelet's configuration

`kubelet.go` renders what the upstream kubelet of a node is given, from the plain struct `KubeletParams`:

| Function | Output |
|---|---|
| `RenderKubeletConfig` | the `KubeletConfiguration` file (`kubelet.config.k8s.io/v1beta1`) |
| `RenderKubeconfig` | the kubeconfig of the API server |
| `KubeletArgs` | `--config`, `--kubeconfig` and `--hostname-override`, nothing else |

What always holds, whatever the parameters:

- `containerRuntimeEndpoint` is the endpoint passed in, `unix://` and the absolute path of a socket. `imageServiceEndpoint` is not set, so the kubelet uses the same endpoint for images. No other runtime is named.
- The kubelet requests no certificate: `rotateCertificates` and `serverTLSBootstrap` are false, there is no `--bootstrap-kubeconfig`, and the kubeconfig names the client certificate and key files and holds no token. The serving certificate is `tlsCertFile` and `tlsPrivateKeyFile`; without them the kubelet would sign its own.
- Anonymous access is off, no static Pod path or URL is set, and `tlsMinVersion` is `VersionTLS13`.

A field that is not rendered keeps upstream's default; among them is authorization, which is `Webhook` in a configuration file.

No parameter has a default here. A function refuses an empty or malformed value among the fields it uses: a runtime endpoint with an `EndpointError`, any other field with a `ParamError` that names it. File names must be clean absolute paths, because the kubelet resolves a relative one against a directory of its own. The node name must be a lower-case DNS subdomain, as Kubernetes requires (the kubelet would lower-case any other, and it would no longer match its client certificate), of at most 63 characters, because the kubelet registers it also as the value of the `kubernetes.io/hostname` label. A port in the API server's URL must be from 1 through 65535. The cluster domain must be a lower-case DNS subdomain, because the kubelet builds the Pods' DNS search suffixes from it.

The field names are the same in the kubelet of every recipe. When a recipe is added, confirm them in `staging/src/k8s.io/kubelet/config/v1beta1/types.go` of that release, and the flags in `cmd/kubelet/app/options/options.go`: for this API version the kubelet only logs a field it does not know and starts without it, so a renamed field would silently lose its setting.

## The build tag

The recipes are compiled only under the shared `kubernetes` build tag. The kubelet's configuration is too. Without the tag `Recipes`, `Lookup` and `RenderKubeletConfig` return `ErrNotBuilt` (`stub.go`), and `RenderKubeconfig` and `KubeletArgs` do not exist; the types, the errors and `ParseMinor` are the same in both tag states. `make test-nokubernetes` runs the package without the tag.
