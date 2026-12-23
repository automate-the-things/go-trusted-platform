// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package kubemap

import "strings"

// The rules. Each native rule names the row of docs/kubernetes/architecture.md
// §7 it implements; each rule for a feature of the §6.3 table names that row
// too. A rule with a name of its own covers a kind or field neither table
// lists. ruleTable lists them in the order of the docs table
// (docs/kubernetes-assess/engineering.md).

const launchPolicy = "operator-only privilege class: refused to tenant units and on the API front; full Kubernetes only, where the tenant's signed launch policy must admit it"

// §7, native.
var (
	rNamespace      = native("namespace inside the tenant", "Namespace")
	rPod            = native("unit instance", "Pod")
	rContainers     = native("unit template containers, role `main` or `sidecar`", "Pod `containers[]`, sidecars")
	rInit           = native("role `init`, run in order before `main`", "`initContainers`")
	rProbes         = native("probes on the container; readiness gates registration and the service address", "liveness, readiness and startup probes")
	rRestartPolicy  = native("restart policy on the unit; replacement by the controller", "`restartPolicy`")
	rReplicas       = native("scale: a replica count", "Deployment `replicas`")
	rRolling        = native("rolling strategy", "Deployment `strategy` RollingUpdate (`maxSurge`, `maxUnavailable`)")
	rRecreate       = native("A/B switch; further strategies on the same interface", "Deployment `strategy` Recreate, blue/green, canary")
	rRevisions      = native("previous release generations kept; transparency-log record", "revision history, rollback")
	rStatefulSet    = native("scale with stable identity: ordinal names, per-instance volumes, ordered rollout", "StatefulSet")
	rDaemonSet      = native("scale: one instance per node matching a selector; a DaemonSet that needs host access is reported for that field", "DaemonSet", "DaemonSets")
	rJob            = native("job unit; a schedule on the scheduler", "Job, CronJob")
	rHPA            = native("a scale target driven by a metric", "HorizontalPodAutoscaler", "Metrics API and HorizontalPodAutoscaler")
	rConfigMap      = native("parameter-store references, resolved at launch as environment or files", "ConfigMap, `envFrom`, config volume")
	rSecret         = native("secret references released by go-xkms at launch", "Secret, secret volume")
	rResources      = native("placement resources and runtime limits", "`resources.requests` and `limits`")
	rNodeSelector   = native("placement constraints", "`nodeSelector`, node affinity")
	rPodAffinity    = native("placement affinity and anti-affinity over groups", "pod affinity and anti-affinity")
	rSpread         = native("placement spread with a maximum skew", "`topologySpreadConstraints`")
	rTolerations    = native("node cordon and drain; taints", "taints, tolerations, cordon, drain")
	rPriority       = noted("none", "PriorityClass preemption has no effect: accepted and ignored", "PriorityClass, preemption", "PriorityClass preemption, user-set taints")
	rClusterIP      = native("service address in the tenant VRF, a registry name, a DNS name", "Service ClusterIP")
	rHeadless       = native("DNS records per ready instance", "headless Service")
	rLoadBalancer   = native("gatewayd load-balancer address", "Service LoadBalancer")
	rIngress        = native("routes on gatewayd's reverse proxy, certificate by ACME", "Ingress, Gateway API HTTPRoute")
	rNetworkPolicy  = native("selector policy, compiled to OpenFlow at the instance's port, default deny", "NetworkPolicy")
	rVolumeClaim    = native("a volume declared in the descriptor, per instance; a pool as class", "PersistentVolumeClaim, StorageClass")
	rEmptyDir       = native("a unit-scoped scratch volume", "`emptyDir`")
	rServiceAccount = native("the service identity (SVID)", "ServiceAccount")
	rProjectedToken = native("a token signed by go-xkms for the same identity", "projected service-account token")
	rPDB            = native("minimum available during drain and rollout", "PodDisruptionBudget")
	rLaunchPolicy   = native("launch policy: default deny, signed images, provenance", "PodSecurity admission, image policy")
	rRuntimeClass   = native("isolation class", "RuntimeClass")
)

// §7 and §6.3, not native.
var (
	rNodePort       = rule(FullKubernetes, "none natively; full Kubernetes only: the API front serves LoadBalancer instead", "Service NodePort", "NodePort")
	rHost           = rule(FullKubernetes, launchPolicy, "`hostPath`, `hostNetwork`, `hostPID`, `privileged`", "`privileged`, `hostPath`, `hostNetwork`, `hostPID`, host ports, added device access")
	rRBAC           = rule(APIFront, "Kubernetes RBAC inside a Kubernetes API only; not carried by import", "Role, ClusterRole, bindings")
	rCRD            = rule(APIFront, "served by the upstream API server on the API front and full Kubernetes; refused by import", "CustomResourceDefinition, operators")
	rDevicePlugins  = rule(FullKubernetes, "no kubelet plugin registration on the API front: needs full Kubernetes", "Third-party CNI and CSI drivers, device plugins")
	rNodeLevel      = rule(FullKubernetes, "a node-level API or node configuration: not served by the API front, needs a kubelet node", "Node-level APIs (node proxy, kubelet configuration, static Pods)")
	rCustomResource = rule(APIFront, "a custom resource: served by the upstream API server with its definition on the API front; refused by import", "custom resource")
)

// Kinds and fields neither table lists.
var (
	rUnknownKind     = rule(FullKubernetes, "a built-in kind not in the mapping table: import refuses it; reported as needing full Kubernetes, which serves every upstream kind", "unlisted built-in kind")
	rUnservedVersion = rule(Unsupported, "an apiVersion no supported Kubernetes minor (1.36 and later) serves", "unserved apiVersion")
	rUnknownField    = rule(FullKubernetes, "a field not in the mapping table: import refuses it; reported as needing full Kubernetes", "unlisted field")
	rMalformed       = rule(Unsupported, "not a Kubernetes object: no apiVersion or kind, or a value of the wrong shape", "malformed document")
	rFrontKind       = rule(APIFront, "served by the upstream API server on the API front; import has no native concept for it", "API-only built-in kind")
	rFrontField      = rule(APIFront, "served by an unmodified API server and ordinary Pods; import has no native concept for it", "API-only field")
	rOldVolume       = rule(Unsupported, "an in-tree volume plugin removed from Kubernetes before 1.36", "removed in-tree volume")
	rWindows         = rule(Unsupported, "Windows nodes and options: no path runs Windows containers", "Windows")
	rPullSecret      = noted("image pull through the tenant registry", "images are copied to the tenant's registry (§13); the pull secret is not carried", "`imagePullSecrets`")
	rServiceLinks    = noted("DNS names", "service environment variables are not injected; use the DNS name", "`enableServiceLinks`")
	rSnapshotSource  = rule(Unsupported, "a volume restored from a Kubernetes VolumeSnapshot: snapshots through the Kubernetes API are out of scope (architecture §5.2); import would provision an empty volume", "PersistentVolumeClaim `dataSource` VolumeSnapshot")
	rVolumeSource    = rule(FullKubernetes, "a volume filled at provisioning by a clone of another claim or a volume populator: a CSI driver or populator controller does it, which needs full Kubernetes; import would provision an empty volume", "PersistentVolumeClaim `dataSource` clone or populator")
	rProvisioner     = noted("a pool as class", "the provisioner is replaced by the platform's volume pool", "StorageClass `provisioner`")
)

// ruleTable is every rule, in the order of the docs table. It is private:
// the walker and the docs generator read it, and no caller may change a
// classification for everyone else.
var ruleTable = []*Rule{
	rNamespace, rPod, rContainers, rInit, rProbes, rRestartPolicy, rReplicas, rRolling, rRecreate,
	rRevisions, rStatefulSet, rDaemonSet, rJob, rHPA, rConfigMap, rSecret, rResources,
	rNodeSelector, rPodAffinity, rSpread, rTolerations, rPriority, rClusterIP, rHeadless,
	rLoadBalancer, rNodePort, rIngress, rNetworkPolicy, rVolumeClaim, rEmptyDir, rHost,
	rServiceAccount, rProjectedToken, rRBAC, rPDB, rLaunchPolicy, rCRD, rRuntimeClass,
	rDevicePlugins, rNodeLevel, rCustomResource,
	rUnknownKind, rUnservedVersion, rUnknownField, rMalformed, rFrontKind, rFrontField,
	rOldVolume, rWindows, rPullSecret, rServiceLinks, rProvisioner, rSnapshotSource, rVolumeSource,
}

func rule(c Class, concept string, rows ...string) *Rule {
	return &Rule{Rows: rows, Class: c, Concept: concept}
}

func native(concept string, rows ...string) *Rule { return rule(Native, concept, rows...) }

func noted(concept, note string, rows ...string) *Rule {
	r := native(concept, rows...)
	r.Note = note
	return r
}

// Shared shapes.

var (
	anyNode = &node{}
	// metadataNode is an object's metadata: every field is part of the
	// object, whatever it maps to.
	metadataNode = obj(map[string]field{
		"name": str, "generateName": str, "namespace": str,
		"labels": part(dict(nil, strNode)), "annotations": part(dict(nil, strNode)),
		"uid": {}, "resourceVersion": {}, "generation": {}, "creationTimestamp": {},
		"deletionTimestamp": {}, "deletionGracePeriodSeconds": num64, "ownerReferences": {},
		"finalizers": {}, "managedFields": {}, "selfLink": {},
	})
	labelSelector = anyNode
)

// seccompLike is a seccomp or AppArmor profile: the runtime's default is the
// launch policy's; a node-local profile or none needs a kubelet node.
var seccompLike = obj(map[string]field{
	"type":             when(byValue(map[string]*Rule{"RuntimeDefault": nil}, rNodeLevel), nil),
	"localhostProfile": is(rNodeLevel, nil),
})

var securityCommon = map[string]field{
	"runAsUser":       is(rLaunchPolicy, num64Node),
	"runAsGroup":      is(rLaunchPolicy, num64Node),
	"runAsNonRoot":    is(rLaunchPolicy, nil),
	"seccompProfile":  part(seccompLike),
	"appArmorProfile": part(seccompLike),
	"seLinuxOptions":  is(rNodeLevel, nil),
	"windowsOptions":  is(rWindows, nil),
}

func with(base map[string]field, more map[string]field) map[string]field {
	out := map[string]field{}
	for k, f := range base {
		out[k] = f
	}
	for k, f := range more {
		out[k] = f
	}
	return out
}

var podSecurity = obj(with(securityCommon, map[string]field{
	"fsGroup":                  is(rLaunchPolicy, num64Node),
	"fsGroupChangePolicy":      is(rLaunchPolicy, nil),
	"supplementalGroups":       is(rLaunchPolicy, nil),
	"supplementalGroupsPolicy": is(rLaunchPolicy, nil),
	"seLinuxChangePolicy":      is(rNodeLevel, nil),
	"sysctls":                  when(truthy(rNodeLevel), nil),
}))

var containerSecurity = obj(with(securityCommon, map[string]field{
	"privileged":               when(truthy(rHost), boolNode),
	"allowPrivilegeEscalation": is(rLaunchPolicy, nil),
	"readOnlyRootFilesystem":   is(rLaunchPolicy, nil),
	"procMount":                when(unless(rHost, "Default"), nil),
	"capabilities": part(obj(map[string]field{
		"add":  when(truthy(rHost), nil),
		"drop": is(rLaunchPolicy, nil),
	})),
}))

// resourceName picks the rule of a resource name: the ones the platform
// places by are native; any other (an extended resource) needs a device plugin.
func resourceName(k string) *Rule {
	switch {
	case k == "cpu", k == "memory", k == "ephemeral-storage", strings.HasPrefix(k, "hugepages-"):
		return nil
	}
	return rDevicePlugins
}

var resources = obj(map[string]field{
	"requests": part(dict(resourceName, nil)),
	"limits":   part(dict(resourceName, nil)),
	"claims":   is(rDevicePlugins, nil),
})

var keyRef = map[string]field{
	"configMapKeyRef":  is(rConfigMap, nil),
	"secretKeyRef":     is(rSecret, nil),
	"fieldRef":         is(rFrontField, nil),
	"resourceFieldRef": is(rFrontField, nil),
	"fileKeyRef":       is(rFrontField, nil),
}

var probe = anyNode

func container(role *Rule) *node {
	return obj(map[string]field{
		"name": str, "image": str, "command": strs, "args": strs, "workingDir": str,
		"imagePullPolicy": str,
		"ports": part(list(obj(map[string]field{
			"name": str, "containerPort": num, "protocol": str,
			"hostPort": when(truthy(rHost), numNode),
			"hostIP":   when(truthy(rHost), strNode),
		}))),
		"env": part(list(obj(map[string]field{
			"name": str, "value": str,
			"valueFrom": part(obj(keyRef)),
		}))),
		"envFrom": part(list(obj(map[string]field{
			"prefix":       str,
			"configMapRef": is(rConfigMap, nil),
			"secretRef":    is(rSecret, nil),
		}))),
		"resources":    is(rResources, resources),
		"resizePolicy": is(rFrontField, nil),
		// restartPolicy Always on an init container makes it a sidecar.
		"restartPolicy":      is(role, nil),
		"restartPolicyRules": is(rFrontField, nil),
		"volumeMounts": part(list(obj(map[string]field{
			"name": str, "mountPath": str, "subPath": str, "subPathExpr": str, "readOnly": boolean,
			"recursiveReadOnly": {},
			"mountPropagation":  when(unless(rHost, "None"), nil),
		}))),
		"volumeDevices":            is(rHost, nil),
		"livenessProbe":            is(rProbes, probe),
		"readinessProbe":           is(rProbes, probe),
		"startupProbe":             is(rProbes, probe),
		"lifecycle":                is(rFrontField, nil),
		"terminationMessagePath":   when(unless(rFrontField, "/dev/termination-log"), nil),
		"terminationMessagePolicy": when(unless(rFrontField, "File"), nil),
		"securityContext":          part(containerSecurity),
		"stdin":                    when(truthy(rFrontField), boolNode),
		"stdinOnce":                when(truthy(rFrontField), boolNode),
		"tty":                      when(truthy(rFrontField), boolNode),
		"targetContainerName":      is(rFrontField, nil),
	})
}

var projection = obj(map[string]field{
	"serviceAccountToken": is(rProjectedToken, nil),
	"configMap":           is(rConfigMap, nil),
	"secret":              is(rSecret, nil),
	"downwardAPI":         is(rFrontField, nil),
	"clusterTrustBundle":  is(rFrontField, nil),
	"podCertificate":      is(rFrontField, nil),
})

// volumeSources is the volume sources a Pod volume and a PersistentVolume
// share: each is reported at its field, whatever the object's own class.
var volumeSources = map[string]field{
	"hostPath":   is(rHost, nil),
	"csi":        is(rDevicePlugins, nil),
	"flexVolume": is(rDevicePlugins, nil),
	"nfs":        is(rNodeLevel, nil),
	"iscsi":      is(rNodeLevel, nil),
	"fc":         is(rNodeLevel, nil),
	"local":      is(rNodeLevel, nil),
	"gitRepo":    is(rOldVolume, nil), "glusterfs": is(rOldVolume, nil), "cephfs": is(rOldVolume, nil),
	"rbd": is(rOldVolume, nil), "flocker": is(rOldVolume, nil), "quobyte": is(rOldVolume, nil),
	"scaleIO": is(rOldVolume, nil), "storageos": is(rOldVolume, nil),
	"awsElasticBlockStore": is(rOldVolume, nil), "gcePersistentDisk": is(rOldVolume, nil),
	"azureDisk": is(rOldVolume, nil), "azureFile": is(rOldVolume, nil), "cinder": is(rOldVolume, nil),
	"vsphereVolume": is(rOldVolume, nil), "portworxVolume": is(rOldVolume, nil),
	"photonPersistentDisk": is(rOldVolume, nil),
}

var volume = obj(with(volumeSources, map[string]field{
	"name":                  str,
	"emptyDir":              is(rEmptyDir, nil),
	"configMap":             is(rConfigMap, nil),
	"secret":                is(rSecret, nil),
	"persistentVolumeClaim": is(rVolumeClaim, nil),
	"projected": part(obj(map[string]field{
		"defaultMode": num,
		"sources":     part(list(projection)),
	})),
	"downwardAPI": is(rFrontField, nil),
	"ephemeral": is(rFrontField, obj(map[string]field{
		"volumeClaimTemplate": part(pvcTemplate),
	})),
	"image": is(rFrontField, nil),
}))

// pvSpec is a PersistentVolume's spec: its volume source is walked, so host
// access is named at its field even though the kind is already full
// Kubernetes.
var pvSpec = obj(with(volumeSources, map[string]field{
	"capacity": {}, "accessModes": {}, "persistentVolumeReclaimPolicy": {},
	"storageClassName": {}, "mountOptions": {}, "volumeMode": {}, "nodeAffinity": {},
	"claimRef": {}, "volumeAttributesClassName": {},
}))

var podSpec = obj(map[string]field{
	"containers":          is(rContainers, list(container(rContainers))),
	"initContainers":      is(rInit, list(container(rContainers))),
	"ephemeralContainers": is(rFrontField, list(container(rFrontField))),
	"volumes":             part(list(volume)),
	"restartPolicy":       is(rRestartPolicy, strNode),
	"nodeSelector":        is(rNodeSelector, dict(nil, strNode)),
	"affinity": part(obj(map[string]field{
		"nodeAffinity":    is(rNodeSelector, nil),
		"podAffinity":     is(rPodAffinity, nil),
		"podAntiAffinity": is(rPodAffinity, nil),
	})),
	"topologySpreadConstraints":     is(rSpread, nil),
	"tolerations":                   is(rTolerations, nil),
	"priorityClassName":             is(rPriority, strNode),
	"priority":                      is(rPriority, numNode),
	"preemptionPolicy":              is(rPriority, nil),
	"serviceAccountName":            is(rServiceAccount, strNode),
	"serviceAccount":                is(rServiceAccount, strNode),
	"automountServiceAccountToken":  is(rProjectedToken, boolNode),
	"runtimeClassName":              is(rRuntimeClass, strNode),
	"overhead":                      is(rRuntimeClass, nil),
	"securityContext":               part(podSecurity),
	"hostNetwork":                   when(truthy(rHost), boolNode),
	"hostPID":                       when(truthy(rHost), boolNode),
	"hostIPC":                       when(truthy(rHost), boolNode),
	"hostUsers":                     is(rLaunchPolicy, nil),
	"imagePullSecrets":              when(truthy(rPullSecret), nil),
	"enableServiceLinks":            when(unless(rServiceLinks, false), nil),
	"terminationGracePeriodSeconds": when(unless(rFrontField, 30), num64Node),
	"activeDeadlineSeconds":         is(rFrontField, num64Node),
	"dnsPolicy":                     when(unless(rFrontField, "ClusterFirst", "ClusterFirstWithHostNet"), strNode),
	"dnsConfig":                     is(rFrontField, nil),
	"hostAliases":                   is(rFrontField, nil),
	"hostname":                      is(rFrontField, nil),
	"hostnameOverride":              is(rFrontField, nil),
	"subdomain":                     is(rFrontField, nil),
	"setHostnameAsFQDN":             when(truthy(rFrontField), nil),
	"shareProcessNamespace":         when(truthy(rFrontField), nil),
	"readinessGates":                is(rFrontField, nil),
	"schedulerName":                 when(unless(rFrontField, "default-scheduler"), strNode),
	"schedulingGates":               is(rFrontField, nil),
	"nodeName":                      is(rFrontField, nil),
	"os": part(obj(map[string]field{
		"name": when(byValue(map[string]*Rule{"linux": nil}, rWindows), strNode),
	})),
	"resourceClaims": is(rDevicePlugins, nil),
	"resources":      is(rResources, resources),
})

var podTemplate = obj(map[string]field{"metadata": part(metadataNode), "spec": part(podSpec)})

var deploymentSpec = obj(map[string]field{
	"replicas": is(rReplicas, numNode),
	"selector": part(labelSelector),
	"template": part(podTemplate),
	"strategy": part(obj(map[string]field{
		"type":          when(byValue(map[string]*Rule{"RollingUpdate": rRolling, "Recreate": rRecreate}, rFrontField), nil),
		"rollingUpdate": is(rRolling, nil),
	})),
	"revisionHistoryLimit":    is(rRevisions, numNode),
	"progressDeadlineSeconds": when(unless(rFrontField, 600), numNode),
	"minReadySeconds":         when(unless(rFrontField, 0), numNode),
	"paused":                  when(truthy(rFrontField), nil),
})

// dataSource picks the rule of a claim's dataSource or dataSourceRef: a
// snapshot restore is out of scope, a clone or a populator needs full
// Kubernetes. No data source is an empty volume, which is native.
func dataSource(v any) *Rule {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	group, _ := m["apiGroup"].(string)
	kind, _ := m["kind"].(string)
	if group == "snapshot.storage.k8s.io" && kind == "VolumeSnapshot" {
		return rSnapshotSource
	}
	return rVolumeSource
}

var dataSourceNode = obj(map[string]field{"apiGroup": {}, "kind": {}, "name": {}, "namespace": {}})

// pvcSpec is the spec of a PersistentVolumeClaim, whether standalone, a
// StatefulSet's claim template or an ephemeral volume's.
var pvcSpec = obj(map[string]field{
	"accessModes": {},
	"resources": part(obj(map[string]field{
		"requests": {}, "limits": {},
	})),
	"storageClassName":          {},
	"volumeMode":                {},
	"volumeName":                {},
	"volumeAttributesClassName": {},
	"selector":                  part(labelSelector),
	"dataSource":                when(dataSource, dataSourceNode),
	"dataSourceRef":             when(dataSource, dataSourceNode),
})

// pvcTemplate is a claim inside another object: a StatefulSet's claim
// template or an ephemeral volume's.
var pvcTemplate = obj(map[string]field{"metadata": part(metadataNode), "spec": part(pvcSpec), "status": {}, "apiVersion": {}, "kind": {}})

var statefulSetSpec = obj(map[string]field{
	"replicas":             is(rReplicas, numNode),
	"selector":             part(labelSelector),
	"template":             part(podTemplate),
	"serviceName":          is(rHeadless, nil),
	"volumeClaimTemplates": is(rVolumeClaim, list(pvcTemplate)),
	"podManagementPolicy":  when(unless(rFrontField, "OrderedReady"), nil),
	"updateStrategy": part(obj(map[string]field{
		"type":          when(byValue(map[string]*Rule{"RollingUpdate": rRolling}, rFrontField), nil),
		"rollingUpdate": is(rRolling, nil),
	})),
	"revisionHistoryLimit":                 is(rRevisions, numNode),
	"minReadySeconds":                      when(unless(rFrontField, 0), numNode),
	"persistentVolumeClaimRetentionPolicy": is(rFrontField, nil),
	"ordinals":                             is(rFrontField, nil),
})

var daemonSetSpec = obj(map[string]field{
	"selector": part(labelSelector),
	"template": part(podTemplate),
	"updateStrategy": part(obj(map[string]field{
		"type":          when(byValue(map[string]*Rule{"RollingUpdate": rRolling}, rFrontField), nil),
		"rollingUpdate": is(rRolling, nil),
	})),
	"revisionHistoryLimit": is(rRevisions, numNode),
	"minReadySeconds":      when(unless(rFrontField, 0), numNode),
})

var jobSpec = obj(map[string]field{
	"template":                part(podTemplate),
	"parallelism":             is(rJob, numNode),
	"completions":             is(rJob, numNode),
	"backoffLimit":            is(rJob, numNode),
	"activeDeadlineSeconds":   is(rJob, num64Node),
	"ttlSecondsAfterFinished": is(rJob, numNode),
	"selector":                part(labelSelector),
	"manualSelector":          when(truthy(rFrontField), nil),
	"completionMode":          when(unless(rFrontField, "NonIndexed"), nil),
	"suspend":                 when(truthy(rFrontField), nil),
	"podFailurePolicy":        is(rFrontField, nil),
	"backoffLimitPerIndex":    is(rFrontField, numNode),
	"maxFailedIndexes":        is(rFrontField, numNode),
	"podReplacementPolicy":    when(unless(rFrontField, "TerminatingOrFailed"), nil),
	"successPolicy":           is(rFrontField, nil),
	"managedBy":               is(rFrontField, nil),
})

var cronJobSpec = obj(map[string]field{
	"schedule":                   is(rJob, nil),
	"timeZone":                   is(rJob, nil),
	"jobTemplate":                part(obj(map[string]field{"metadata": part(metadataNode), "spec": part(jobSpec)})),
	"concurrencyPolicy":          when(unless(rFrontField, "Allow"), nil),
	"suspend":                    when(truthy(rFrontField), nil),
	"successfulJobsHistoryLimit": is(rJob, numNode),
	"failedJobsHistoryLimit":     is(rJob, numNode),
	"startingDeadlineSeconds":    is(rFrontField, num64Node),
})

var serviceSpec = obj(map[string]field{
	"type": when(byValue(map[string]*Rule{
		"ClusterIP": rClusterIP, "LoadBalancer": rLoadBalancer, "NodePort": rNodePort,
	}, rFrontField), strNode),
	"clusterIP": when(byValue(map[string]*Rule{"None": rHeadless}, nil), strNode),
	"ports": part(list(obj(map[string]field{
		"name": str, "port": num, "targetPort": {}, "protocol": str, "appProtocol": str,
		"nodePort": {pickIn: explicitPort(rNodePort, []string{"f:spec", "f:ports", "", "f:nodePort"}, []string{"f:spec", "f:ports", "", "f:port"}, 2), node: numNode},
	}))),
	"selector":              part(dict(nil, strNode)),
	"clusterIPs":            {},
	"ipFamilies":            {},
	"ipFamilyPolicy":        {},
	"internalTrafficPolicy": when(unless(rFrontField, "Cluster"), nil),
	"externalTrafficPolicy": when(unless(rFrontField, "Cluster"), nil),
	// allocateLoadBalancerNodePorts is no requirement either way: true is
	// Kubernetes' default for every LoadBalancer, and the ports it allocates
	// are not ones the workload asked for.
	"allocateLoadBalancerNodePorts": boolean,
	"healthCheckNodePort":           {pickIn: explicitPort(rNodePort, []string{"f:spec", "f:healthCheckNodePort"}, []string{"f:spec", "f:externalTrafficPolicy"}, -1), node: numNode},
	"sessionAffinity":               when(unless(rFrontField, "None"), nil),
	"sessionAffinityConfig":         is(rFrontField, nil),
	"loadBalancerIP":                is(rFrontField, nil),
	"loadBalancerSourceRanges":      is(rFrontField, nil),
	"loadBalancerClass":             is(rFrontField, nil),
	"externalIPs":                   is(rFrontField, nil),
	"externalName":                  is(rFrontField, nil),
	"publishNotReadyAddresses":      when(truthy(rFrontField), nil),
	"trafficDistribution":           is(rFrontField, nil),
})

var hpaSpec = obj(map[string]field{
	"scaleTargetRef":                 {},
	"minReplicas":                    num,
	"maxReplicas":                    num,
	"targetCPUUtilizationPercentage": num,
	"metrics": part(list(obj(map[string]field{
		"type":              when(byValue(map[string]*Rule{"Resource": nil, "ContainerResource": nil}, rFrontField), nil),
		"resource":          {},
		"containerResource": {},
		"pods":              {},
		"object":            {},
		"external":          {},
	}))),
	"behavior": is(rFrontField, nil),
})

// kinds is every kind the table lists, by group and kind. A kind not here is
// a custom resource (APIFront) when its group is not Kubernetes' own, and
// rUnknownKind when it is.
var kinds = map[string]*KindRule{}

func kind(group, k string, versions []string, r *Rule, spec map[string]field) {
	kinds[group+"/"+k] = &KindRule{Group: group, Kind: k, Versions: versions, Rule: r, spec: spec}
}

var (
	v1       = []string{"v1"}
	hpaVers  = []string{"v2", "v1"}
	gwRoutes = []string{"v1", "v1beta1"}
)

func init() {
	kind("", "Namespace", v1, rNamespace, map[string]field{"spec": part(anyNode)})
	kind("", "Pod", v1, rPod, map[string]field{"spec": part(podSpec)})
	kind("apps", "Deployment", v1, rReplicas, map[string]field{"spec": part(deploymentSpec)})
	kind("apps", "StatefulSet", v1, rStatefulSet, map[string]field{"spec": part(statefulSetSpec)})
	kind("apps", "DaemonSet", v1, rDaemonSet, map[string]field{"spec": part(daemonSetSpec)})
	kind("batch", "Job", v1, rJob, map[string]field{"spec": part(jobSpec)})
	kind("batch", "CronJob", v1, rJob, map[string]field{"spec": part(cronJobSpec)})
	kind("autoscaling", "HorizontalPodAutoscaler", hpaVers, rHPA, map[string]field{"spec": part(hpaSpec)})
	data := map[string]field{"data": {}, "binaryData": {}, "stringData": {}, "immutable": {}, "type": {}}
	kind("", "ConfigMap", v1, rConfigMap, data)
	kind("", "Secret", v1, rSecret, data)
	kind("scheduling.k8s.io", "PriorityClass", v1, rPriority,
		map[string]field{"value": num, "globalDefault": {}, "preemptionPolicy": {}, "description": {}})
	kind("", "Service", v1, rClusterIP, map[string]field{"spec": part(serviceSpec)})
	kind("networking.k8s.io", "Ingress", v1, rIngress, map[string]field{"spec": part(anyNode)})
	kind("gateway.networking.k8s.io", "HTTPRoute", gwRoutes, rIngress, map[string]field{"spec": part(anyNode)})
	kind("networking.k8s.io", "NetworkPolicy", v1, rNetworkPolicy, map[string]field{"spec": part(anyNode)})
	kind("", "PersistentVolumeClaim", v1, rVolumeClaim, map[string]field{"spec": part(pvcSpec)})
	kind("storage.k8s.io", "StorageClass", v1, rVolumeClaim, map[string]field{
		"provisioner": is(rProvisioner, nil), "parameters": {}, "reclaimPolicy": {},
		"volumeBindingMode": {}, "allowVolumeExpansion": {}, "mountOptions": {}, "allowedTopologies": {},
	})
	kind("", "ServiceAccount", v1, rServiceAccount, map[string]field{
		"secrets": {}, "imagePullSecrets": when(truthy(rPullSecret), nil), "automountServiceAccountToken": {},
	})
	kind("policy", "PodDisruptionBudget", v1, rPDB, map[string]field{"spec": part(anyNode)})
	kind("node.k8s.io", "RuntimeClass", v1, rRuntimeClass, map[string]field{"handler": {}, "overhead": {}, "scheduling": {}})
	for _, k := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"} {
		kind("rbac.authorization.k8s.io", k, v1, rRBAC, nil)
	}
	kind("apiextensions.k8s.io", "CustomResourceDefinition", v1, rCRD, nil)

	// Pod templates outside the table: their kind is API-only, and their Pods
	// are still walked for host access.
	kind("apps", "ReplicaSet", v1, rFrontKind, map[string]field{"spec": part(obj(map[string]field{
		"replicas": num, "selector": part(labelSelector), "template": part(podTemplate), "minReadySeconds": num,
	}))})
	kind("", "ReplicationController", v1, rFrontKind, map[string]field{"spec": part(obj(map[string]field{
		"replicas": num, "selector": {}, "template": part(podTemplate), "minReadySeconds": num,
	}))})
	kind("", "PodTemplate", v1, rFrontKind, map[string]field{"template": part(podTemplate)})

	for _, gk := range [][2]string{
		{"", "LimitRange"}, {"", "ResourceQuota"}, {"", "Endpoints"}, {"", "Event"},
		{"discovery.k8s.io", "EndpointSlice"}, {"coordination.k8s.io", "Lease"},
		{"networking.k8s.io", "IngressClass"}, {"apps", "ControllerRevision"},
		{"admissionregistration.k8s.io", "ValidatingWebhookConfiguration"},
		{"admissionregistration.k8s.io", "MutatingWebhookConfiguration"},
		{"admissionregistration.k8s.io", "ValidatingAdmissionPolicy"},
		{"admissionregistration.k8s.io", "ValidatingAdmissionPolicyBinding"},
		{"apiregistration.k8s.io", "APIService"}, {"certificates.k8s.io", "CertificateSigningRequest"},
		{"flowcontrol.apiserver.k8s.io", "FlowSchema"}, {"flowcontrol.apiserver.k8s.io", "PriorityLevelConfiguration"},
	} {
		kind(gk[0], gk[1], v1, rFrontKind, nil)
	}
	for _, k := range []string{"Gateway", "GatewayClass", "GRPCRoute", "ReferenceGrant"} {
		kind("gateway.networking.k8s.io", k, gwRoutes, rCustomResource, nil)
	}

	kind("", "Node", v1, rNodeLevel, nil)
	kind("", "PersistentVolume", v1, rNodeLevel, map[string]field{"spec": part(pvSpec)})
	for _, k := range []string{"CSIDriver", "CSINode", "VolumeAttachment", "CSIStorageCapacity"} {
		kind("storage.k8s.io", k, v1, rDevicePlugins, nil)
	}
	for _, k := range []string{"ResourceClaim", "ResourceClaimTemplate", "DeviceClass", "ResourceSlice"} {
		kind("resource.k8s.io", k, v1, rDevicePlugins, nil)
	}
}
