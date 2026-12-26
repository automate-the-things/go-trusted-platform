# Kubernetes DNS

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: the platform DNS (`pkg/dns`, `platformctl dns zone` and `platformctl dns record`) serves the zones and records it is given. Nothing creates or fills a Kubernetes cluster zone.

## Scope

Will use the platform's `dns` row; no separate DNS deployment in the cluster. It will be built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Design

**The names.** `pkg/kubedns` turns the state of one service into its records, following the Kubernetes DNS specification, schema version 1.1.0. The zone name is a parameter.

| Record | Name | Value |
|---|---|---|
| TXT | `dns-version.<zone>.` | `1.1.0` |
| A, AAAA | `<service>.<namespace>.svc.<zone>.` | Each service address; for a headless service, each address of a ready instance |
| A, AAAA | `<hostname>.<service>.<namespace>.svc.<zone>.` | Headless only: each address of that ready instance |
| SRV | `_<port>._<protocol>.<service>.<namespace>.svc.<zone>.` | Per named port: the port and the service name; for a headless service, one per ready instance with the instance's name |
| PTR | The address in `in-addr.arpa.` or `ip6.arpa.` | The service name; for a headless service, the instance's name |

A `loadBalancer` exposure is named like `cluster`. A port with no name has no SRV record, and an instance that is not ready has no record. A namespace, service, port or host name that is not a lower-case DNS label, and a zone that is not a lower-case domain name, are refused, never rewritten.

**The source.** The records come from the tenant's native service state: the exposure kind, the service addresses and ports, and the ready instances. No Kubernetes object is read and no `k8s.io` module is linked.

**The address.** The cluster DNS address is one address reserved in the cluster's service range and declared as a service address in the tenant's VRF on port 53, UDP and TCP.

**The tag.** The package is compiled only under `kubernetes`. Without the tag `Built` is false and only the error types remain; `make test-nokubernetes` tests that state.

**Status.** The names are built. Writing them to the zone and serving the address are not: the [plan](../plans/2975.md) has their slices and the open questions.

## Acceptance

The requirement is row `kubernetes-dns` of [SPEC.md](../SPEC.md).
