# kubectl credential plugin format

> **Status: REFERENCE** · Last verified: 2026-12-28
> The part of the Kubernetes client credential plugin format that the platform uses. This page describes the upstream pages; it is not a copy.

| Upstream page | Version |
|---|---|
| [Authenticating, "client-go credential plugins"](https://v1-36.docs.kubernetes.io/docs/reference/access-authn-authz/authentication/#client-go-credential-plugins) | Kubernetes 1.36; branch `release-1.36` of `kubernetes/website`, page last changed 21 February 2026 (commit `0249d0694b5f`) |
| [Client Authentication (v1)](https://v1-36.docs.kubernetes.io/docs/reference/config-api/client-authentication.v1/) | Kubernetes 1.36, the same branch; API version `client.authentication.k8s.io/v1` |

The code is `pkg/cli/commands/kube/execcredential.go`, behind the `kubernetes` build tag. Its types are the platform's own: `platformctl` links no `k8s.io` module. No command calls it yet; the command is part of row `kubernetes-credential-plugin` ([docs/plans/4200.md](../../plans/4200.md)).

## Request

`kubectl` runs the plugin with an `ExecCredential` document, in JSON, in the environment variable `KUBERNETES_EXEC_INFO`.

| Field | Use |
|---|---|
| `apiVersion` | Must be `client.authentication.k8s.io/v1`. Another version is refused with an error that names it |
| `kind` | Must be `ExecCredential` |
| `spec.interactive` | Not read: the plugin never asks for input |
| `spec.cluster` | Not read: `kubectl` sends it only when the kubeconfig sets `provideClusterInfo` |

A variable that is absent or empty is accepted: the plugin was then not run by `kubectl`.

## Answer

The plugin writes one `ExecCredential` document, in JSON, to standard output.

| Field | Content |
|---|---|
| `apiVersion` | `client.authentication.k8s.io/v1` |
| `kind` | `ExecCredential` |
| `status.clientCertificateData` | The client certificate in PEM, followed by any intermediate certificates |
| `status.clientKeyData` | The private key of that certificate, in PEM |
| `status.expirationTimestamp` | The end of the client certificate (`notAfter`), an RFC 3339 time in UTC |
| `status.token` | Not written: the platform gives a certificate, not a bearer token |

Upstream requires `clientCertificateData` and `clientKeyData` together. The code refuses a certificate and a key that do not belong together, and then writes nothing.

`kubectl` keeps the answer in memory until `expirationTimestamp`, until the server answers with status 401, or until it exits, whichever is first.

## Not used

- The API version `client.authentication.k8s.io/v1beta1`.
- `provideClusterInfo`, and the per-cluster `config` that comes with it.
