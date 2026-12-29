# Kubernetes assess: engineering

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Feature: [README](README.md). Design: [architecture](../kubernetes/architecture.md#7-kubernetes-to-native-mapping).

## The report

`platformctl kube assess` (`pkg/cli/commands/kube/assess.go`, `report.go`) classifies every object it read with the rule table below and prints one report in the root's `--output` format. It reads and reports; it changes nothing.

- **Every object has a class, a field and a reason.** Its class is the worst class of its findings; JSON and YAML carry every finding (`path`, `class`, `rule`, `reason`, `note`). The table shows, per object, the findings that decide its class (for a native object, its kind) and every note, then a summary line. A table cell escapes control and format characters (`\x1b`, `\u202e`) from the manifest; JSON and YAML keep the original strings. A failed write of the table or the summary fails assess.
- **A List is flattened**: each item is an object of its own, with the List's source and document number. A member of a typed list that names neither `apiVersion` nor `kind` takes them from the list. Lists nested more than 32 deep are refused. A List is known by its exact API identity only: the generic `v1` `List`, a typed list a built-in API version serves (a version-aware catalog, `ServiceCIDRList` and removed versions included), or the `listKind` a CustomResourceDefinition in the manifest set declares for that group and version. Any other kind ending in `List` (an `AllowList` whose items are `Allow` objects) is the custom resource it is. A live cluster read applies the built-in identities only: the reader emits each resource on its own.
- **An object another object made is not counted twice.** An object whose chain of controller owners (`metadata.ownerReferences` with `controller: true`) ends at an object of the same input is listed under that owner's `owned`, with its own class and findings, and is not counted in the summary or by `--fail-on`: import creates only the owner. The owner is matched by uid, kind and namespace: the same namespace, or none on an owner of a kind known to be cluster-scoped (an omitted namespace on a namespaced or unknown kind proves nothing); an owner that is absent, a namespace that does not match, a uid two objects share, a reference without a uid, or a chain that loops leaves the object listed and counted itself.
- **`--fail-on <class>`** (`native`, `api-front`, `full-kubernetes`, `unsupported`) prints the report, then exits non-zero with a `FailOnError` when a listed object is of that class or worse. Without it the exit code is zero when the report is complete. An unknown class is refused before any input is read.
- **The JSON and YAML report has a version** (`version: kube-assess/v1`; `reportVersion` in `report.go`).

## The rule table

`pkg/kubemap` is the one table of how a Kubernetes kind or field maps to the platform. `platformctl kube assess` classifies with it. `platformctl kube import` is not implemented: it reads its input and then returns a `NotShippedError`. The table reads generic documents and links no Kubernetes module; it is pure standard library and carries no build tag, so its tests run under the default tag set.

- **Classes**, from best to worst: `native` (the kind and every field have a native concept, §7), `api-front` (an unmodified API server and ordinary Pods serve it; import refuses it), `full-kubernetes` (it needs a kubelet node or host access), `unsupported` (no path serves it).
- **An object's class is the worst class of its findings.** Every finding is reported, not only the deciding one: the kind's, then each field that has a rule of its own, a note, or no rule at all.
- **What is not listed is not native.** A built-in kind the table does not list is `full-kubernetes`; a kind of any other group is a custom resource, `api-front`; an apiVersion no supported minor serves (a removed group version, any version of a removed group such as `settings.k8s.io`, or any version of a removed kind such as `PodPreset` or `PodSecurityPolicy`) is `unsupported`. A number field takes only an integer that fits its Kubernetes type (32 or 64 bits): a quoted, fractional or out-of-range value is malformed, `unsupported`. A field the table does not list is named and is `full-kubernetes`.
- **Host access** (`privileged`, `hostPath`, `hostNetwork`, `hostPID`, `hostIPC`, host ports, added capabilities, devices, mount propagation) is `full-kubernetes`, and the tenant's signed launch policy must admit it.
- **A lost but harmless effect keeps the class and adds a note**: PriorityClass preemption, image pull secrets, service links, the provisioner of a StorageClass.
- **Defaults Kubernetes fills in itself** (`terminationMessagePath`, `dnsPolicy: ClusterFirst`, `schedulerName: default-scheduler`, `progressDeadlineSeconds: 600` and the like) change nothing, so a live cluster's object classifies as its manifest does.
- **A node port the API server allocated is not a request.** On a live Service whose field ownership (`metadata.managedFields`) shows that no manager set the port, and that the manager that set the Service's type and port wrote them in the second the Service was created, the node port has no finding. When that manager's record is newer, the port is a finding whose reason says its provenance is unknown. In a manifest, a node port is always a finding.
- **Paths** name the field from the document root; a list element is named by its `name` when it has one (`spec.template.spec.containers[web].securityContext.privileged`), by its index when it has none or the name holds `.`, `[` or `]`.

The tables below are generated from the rules; `TestDocsTableMatchesRules` fails when they differ. Regenerate with `go test ./pkg/kubemap -run TestDocsTableMatchesRules -update`. `TestRules_EveryArchitectureRowHasARule` fails when a row of architecture §7 or of the §6.3 table has no rule or no test case.

<!-- generated by pkg/kubemap TestDocsTableMatchesRules -update: begin -->
| Kubernetes kind or field | Class | Native concept or reason | Note |
|---|---|---|---|
| Namespace | native | namespace inside the tenant |  |
| Pod | native | unit instance |  |
| Pod `containers[]`, sidecars | native | unit template containers, role `main` or `sidecar` |  |
| `initContainers` | native | role `init`, run in order before `main` |  |
| liveness, readiness and startup probes | native | probes on the container; readiness gates registration and the service address |  |
| `restartPolicy` | native | restart policy on the unit; replacement by the controller |  |
| Deployment `replicas` | native | scale: a replica count |  |
| Deployment `strategy` RollingUpdate (`maxSurge`, `maxUnavailable`) | native | rolling strategy |  |
| Deployment `strategy` Recreate, blue/green, canary | native | A/B switch; further strategies on the same interface |  |
| revision history, rollback | native | previous release generations kept; transparency-log record |  |
| StatefulSet | native | scale with stable identity: ordinal names, per-instance volumes, ordered rollout |  |
| DaemonSet; DaemonSets | native | scale: one instance per node matching a selector; a DaemonSet that needs host access is reported for that field |  |
| Job, CronJob | native | job unit; a schedule on the scheduler |  |
| HorizontalPodAutoscaler; Metrics API and HorizontalPodAutoscaler | native | a scale target driven by a metric |  |
| ConfigMap, `envFrom`, config volume | native | parameter-store references, resolved at launch as environment or files |  |
| Secret, secret volume | native | secret references released by go-xkms at launch |  |
| `resources.requests` and `limits` | native | placement resources and runtime limits |  |
| `nodeSelector`, node affinity | native | placement constraints |  |
| pod affinity and anti-affinity | native | placement affinity and anti-affinity over groups |  |
| `topologySpreadConstraints` | native | placement spread with a maximum skew |  |
| taints, tolerations, cordon, drain | native | node cordon and drain; taints |  |
| PriorityClass, preemption; PriorityClass preemption, user-set taints | native | none | PriorityClass preemption has no effect: accepted and ignored |
| Service ClusterIP | native | service address in the tenant VRF, a registry name, a DNS name |  |
| headless Service | native | DNS records per ready instance |  |
| Service LoadBalancer | native | gatewayd load-balancer address |  |
| Service NodePort; NodePort | full-kubernetes | none natively; full Kubernetes only: the API front serves LoadBalancer instead |  |
| Ingress, Gateway API HTTPRoute | native | routes on gatewayd's reverse proxy, certificate by ACME |  |
| NetworkPolicy | native | selector policy, compiled to OpenFlow at the instance's port, default deny |  |
| PersistentVolumeClaim, StorageClass | native | a volume declared in the descriptor, per instance; a pool as class |  |
| `emptyDir` | native | a unit-scoped scratch volume |  |
| `hostPath`, `hostNetwork`, `hostPID`, `privileged`; `privileged`, `hostPath`, `hostNetwork`, `hostPID`, host ports, added device access | full-kubernetes | operator-only privilege class: refused to tenant units and on the API front; full Kubernetes only, where the tenant's signed launch policy must admit it |  |
| ServiceAccount | native | the service identity (SVID) |  |
| projected service-account token | native | a token signed by go-xkms for the same identity |  |
| Role, ClusterRole, bindings | api-front | Kubernetes RBAC inside a Kubernetes API only; not carried by import |  |
| PodDisruptionBudget | native | minimum available during drain and rollout |  |
| PodSecurity admission, image policy | native | launch policy: default deny, signed images, provenance |  |
| CustomResourceDefinition, operators | api-front | served by the upstream API server on the API front and full Kubernetes; refused by import |  |
| RuntimeClass | native | isolation class |  |
| Third-party CNI and CSI drivers, device plugins | full-kubernetes | no kubelet plugin registration on the API front: needs full Kubernetes |  |
| Node-level APIs (node proxy, kubelet configuration, static Pods) | full-kubernetes | a node-level API or node configuration: not served by the API front, needs a kubelet node |  |
| custom resource | api-front | a custom resource: served by the upstream API server with its definition on the API front; refused by import |  |
| unlisted built-in kind | full-kubernetes | a built-in kind not in the mapping table: import refuses it; reported as needing full Kubernetes, which serves every upstream kind |  |
| unserved apiVersion | unsupported | an apiVersion no supported Kubernetes minor (1.36 and later) serves |  |
| unlisted field | full-kubernetes | a field not in the mapping table: import refuses it; reported as needing full Kubernetes |  |
| malformed document | unsupported | not a Kubernetes object: no apiVersion or kind, or a value of the wrong shape |  |
| API-only built-in kind | api-front | served by the upstream API server on the API front; import has no native concept for it |  |
| API-only field | api-front | served by an unmodified API server and ordinary Pods; import has no native concept for it |  |
| removed in-tree volume | unsupported | an in-tree volume plugin removed from Kubernetes before 1.36 |  |
| Windows | unsupported | Windows nodes and options: no path runs Windows containers |  |
| `imagePullSecrets` | native | image pull through the tenant registry | images are copied to the tenant's registry (§13); the pull secret is not carried |
| `enableServiceLinks` | native | DNS names | service environment variables are not injected; use the DNS name |
| StorageClass `provisioner` | native | a pool as class | the provisioner is replaced by the platform's volume pool |
| PersistentVolumeClaim `dataSource` VolumeSnapshot | unsupported | a volume restored from a Kubernetes VolumeSnapshot: snapshots through the Kubernetes API are out of scope (architecture §5.2); import would provision an empty volume |  |
| PersistentVolumeClaim `dataSource` clone or populator | full-kubernetes | a volume filled at provisioning by a clone of another claim or a volume populator: a CSI driver or populator controller does it, which needs full Kubernetes; import would provision an empty volume |  |

| apiVersion | Kind | Rule |
|---|---|---|
| `v1` | ConfigMap | ConfigMap, `envFrom`, config volume |
| `v1` | Endpoints | API-only built-in kind |
| `v1` | Event | API-only built-in kind |
| `v1` | LimitRange | API-only built-in kind |
| `v1` | Namespace | Namespace |
| `v1` | Node | Node-level APIs (node proxy, kubelet configuration, static Pods) |
| `v1` | PersistentVolume | Node-level APIs (node proxy, kubelet configuration, static Pods) |
| `v1` | PersistentVolumeClaim | PersistentVolumeClaim, StorageClass |
| `v1` | Pod | Pod |
| `v1` | PodTemplate | API-only built-in kind |
| `v1` | ReplicationController | API-only built-in kind |
| `v1` | ResourceQuota | API-only built-in kind |
| `v1` | Secret | Secret, secret volume |
| `v1` | Service | Service ClusterIP |
| `v1` | ServiceAccount | ServiceAccount |
| `admissionregistration.k8s.io/v1` | MutatingWebhookConfiguration | API-only built-in kind |
| `admissionregistration.k8s.io/v1` | ValidatingAdmissionPolicy | API-only built-in kind |
| `admissionregistration.k8s.io/v1` | ValidatingAdmissionPolicyBinding | API-only built-in kind |
| `admissionregistration.k8s.io/v1` | ValidatingWebhookConfiguration | API-only built-in kind |
| `apiextensions.k8s.io/v1` | CustomResourceDefinition | CustomResourceDefinition, operators |
| `apiregistration.k8s.io/v1` | APIService | API-only built-in kind |
| `apps/v1` | ControllerRevision | API-only built-in kind |
| `apps/v1` | DaemonSet | DaemonSet; DaemonSets |
| `apps/v1` | Deployment | Deployment `replicas` |
| `apps/v1` | ReplicaSet | API-only built-in kind |
| `apps/v1` | StatefulSet | StatefulSet |
| `autoscaling/v2`, `autoscaling/v1` | HorizontalPodAutoscaler | HorizontalPodAutoscaler; Metrics API and HorizontalPodAutoscaler |
| `batch/v1` | CronJob | Job, CronJob |
| `batch/v1` | Job | Job, CronJob |
| `certificates.k8s.io/v1` | CertificateSigningRequest | API-only built-in kind |
| `coordination.k8s.io/v1` | Lease | API-only built-in kind |
| `discovery.k8s.io/v1` | EndpointSlice | API-only built-in kind |
| `flowcontrol.apiserver.k8s.io/v1` | FlowSchema | API-only built-in kind |
| `flowcontrol.apiserver.k8s.io/v1` | PriorityLevelConfiguration | API-only built-in kind |
| `gateway.networking.k8s.io/v1`, `gateway.networking.k8s.io/v1beta1` | GRPCRoute | custom resource |
| `gateway.networking.k8s.io/v1`, `gateway.networking.k8s.io/v1beta1` | Gateway | custom resource |
| `gateway.networking.k8s.io/v1`, `gateway.networking.k8s.io/v1beta1` | GatewayClass | custom resource |
| `gateway.networking.k8s.io/v1`, `gateway.networking.k8s.io/v1beta1` | HTTPRoute | Ingress, Gateway API HTTPRoute |
| `gateway.networking.k8s.io/v1`, `gateway.networking.k8s.io/v1beta1` | ReferenceGrant | custom resource |
| `networking.k8s.io/v1` | Ingress | Ingress, Gateway API HTTPRoute |
| `networking.k8s.io/v1` | IngressClass | API-only built-in kind |
| `networking.k8s.io/v1` | NetworkPolicy | NetworkPolicy |
| `node.k8s.io/v1` | RuntimeClass | RuntimeClass |
| `policy/v1` | PodDisruptionBudget | PodDisruptionBudget |
| `rbac.authorization.k8s.io/v1` | ClusterRole | Role, ClusterRole, bindings |
| `rbac.authorization.k8s.io/v1` | ClusterRoleBinding | Role, ClusterRole, bindings |
| `rbac.authorization.k8s.io/v1` | Role | Role, ClusterRole, bindings |
| `rbac.authorization.k8s.io/v1` | RoleBinding | Role, ClusterRole, bindings |
| `resource.k8s.io/v1` | DeviceClass | Third-party CNI and CSI drivers, device plugins |
| `resource.k8s.io/v1` | ResourceClaim | Third-party CNI and CSI drivers, device plugins |
| `resource.k8s.io/v1` | ResourceClaimTemplate | Third-party CNI and CSI drivers, device plugins |
| `resource.k8s.io/v1` | ResourceSlice | Third-party CNI and CSI drivers, device plugins |
| `scheduling.k8s.io/v1` | PriorityClass | PriorityClass, preemption; PriorityClass preemption, user-set taints |
| `storage.k8s.io/v1` | CSIDriver | Third-party CNI and CSI drivers, device plugins |
| `storage.k8s.io/v1` | CSINode | Third-party CNI and CSI drivers, device plugins |
| `storage.k8s.io/v1` | CSIStorageCapacity | Third-party CNI and CSI drivers, device plugins |
| `storage.k8s.io/v1` | StorageClass | PersistentVolumeClaim, StorageClass |
| `storage.k8s.io/v1` | VolumeAttachment | Third-party CNI and CSI drivers, device plugins |
<!-- generated: end -->
