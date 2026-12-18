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

//go:build kubernetes

package kube

import "github.com/jeremyhahn/go-trusted-platform/pkg/kubemap"

// builtinListed is the catalog of the list identities Kubernetes itself
// serves: by apiVersion (group/version, "v1" for the core group), every kind
// whose typed list (kind+"List") a built-in API version returns, current,
// beta, alpha and removed versions alike, so an export of any release is
// read as the list it is. Kinds served only for create (reviews, bindings)
// have no list and are not here. It follows the resource registrations of
// the upstream API groups (k8s.io/api, kube-aggregator, apiextensions,
// metrics) through Kubernetes 1.36, removed groups such as
// auditregistration.k8s.io and settings.k8s.io included.
var builtinListed = map[string][]string{
	"v1": {"ComponentStatus", "ConfigMap", "Endpoints", "Event", "LimitRange",
		"Namespace", "Node", "PersistentVolume", "PersistentVolumeClaim", "Pod",
		"PodTemplate", "ReplicationController", "ResourceQuota", "Secret",
		"Service", "ServiceAccount"},

	"admissionregistration.k8s.io/v1": {"MutatingWebhookConfiguration", "ValidatingWebhookConfiguration",
		"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
		"MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding"},
	"admissionregistration.k8s.io/v1beta1": {"MutatingWebhookConfiguration", "ValidatingWebhookConfiguration",
		"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
		"MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding"},
	"admissionregistration.k8s.io/v1alpha1": {"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
		"MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding"},

	"apiextensions.k8s.io/v1":      {"CustomResourceDefinition"},
	"apiextensions.k8s.io/v1beta1": {"CustomResourceDefinition"},

	"apiregistration.k8s.io/v1":      {"APIService"},
	"apiregistration.k8s.io/v1beta1": {"APIService"},

	"apps/v1":       {"ControllerRevision", "DaemonSet", "Deployment", "ReplicaSet", "StatefulSet"},
	"apps/v1alpha1": {"PetSet"},
	"apps/v1beta1":  {"ControllerRevision", "Deployment", "StatefulSet"},
	"apps/v1beta2":  {"ControllerRevision", "DaemonSet", "Deployment", "ReplicaSet", "StatefulSet"},

	"autoscaling/v1":               {"HorizontalPodAutoscaler"},
	"autoscaling/v2":               {"HorizontalPodAutoscaler"},
	"autoscaling/v2beta1":          {"HorizontalPodAutoscaler"},
	"autoscaling/v2beta2":          {"HorizontalPodAutoscaler"},
	"batch/v1":                     {"CronJob", "Job"},
	"batch/v1beta1":                {"CronJob"},
	"batch/v2alpha1":               {"CronJob", "ScheduledJob"},
	"certificates.k8s.io/v1":       {"CertificateSigningRequest"},
	"certificates.k8s.io/v1beta1":  {"CertificateSigningRequest", "ClusterTrustBundle", "PodCertificateRequest"},
	"certificates.k8s.io/v1alpha1": {"CertificateSigningRequest", "ClusterTrustBundle", "PodCertificateRequest"},

	"auditregistration.k8s.io/v1alpha1": {"AuditSink"},

	"coordination.k8s.io/v1":       {"Lease"},
	"coordination.k8s.io/v1beta1":  {"Lease", "LeaseCandidate"},
	"coordination.k8s.io/v1alpha1": {"LeaseCandidate"},
	"coordination.k8s.io/v1alpha2": {"LeaseCandidate"},

	"discovery.k8s.io/v1":      {"EndpointSlice"},
	"discovery.k8s.io/v1beta1": {"EndpointSlice"},
	"events.k8s.io/v1":         {"Event"},
	"events.k8s.io/v1beta1":    {"Event"},

	"extensions/v1beta1": {"DaemonSet", "Deployment", "HorizontalPodAutoscaler", "Ingress", "Job",
		"NetworkPolicy", "PodSecurityPolicy", "ReplicaSet", "ThirdPartyResource"},

	"flowcontrol.apiserver.k8s.io/v1":       {"FlowSchema", "PriorityLevelConfiguration"},
	"flowcontrol.apiserver.k8s.io/v1beta1":  {"FlowSchema", "PriorityLevelConfiguration"},
	"flowcontrol.apiserver.k8s.io/v1beta2":  {"FlowSchema", "PriorityLevelConfiguration"},
	"flowcontrol.apiserver.k8s.io/v1beta3":  {"FlowSchema", "PriorityLevelConfiguration"},
	"flowcontrol.apiserver.k8s.io/v1alpha1": {"FlowSchema", "PriorityLevelConfiguration"},

	"internal.apiserver.k8s.io/v1alpha1": {"StorageVersion"},

	"networking.k8s.io/v1":       {"Ingress", "IngressClass", "IPAddress", "NetworkPolicy", "ServiceCIDR"},
	"networking.k8s.io/v1beta1":  {"Ingress", "IngressClass", "IPAddress", "ServiceCIDR"},
	"networking.k8s.io/v1alpha1": {"ClusterCIDR", "IPAddress", "ServiceCIDR"},

	"node.k8s.io/v1":       {"RuntimeClass"},
	"node.k8s.io/v1beta1":  {"RuntimeClass"},
	"node.k8s.io/v1alpha1": {"RuntimeClass"},

	"policy/v1":       {"PodDisruptionBudget"},
	"policy/v1beta1":  {"PodDisruptionBudget", "PodSecurityPolicy"},
	"policy/v1alpha1": {"PodDisruptionBudget"},

	"rbac.authorization.k8s.io/v1":       {"ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"},
	"rbac.authorization.k8s.io/v1beta1":  {"ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"},
	"rbac.authorization.k8s.io/v1alpha1": {"ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"},

	"resource.k8s.io/v1":      {"DeviceClass", "ResourceClaim", "ResourceClaimTemplate", "ResourceSlice"},
	"resource.k8s.io/v1beta1": {"DeviceClass", "ResourceClaim", "ResourceClaimTemplate", "ResourceSlice"},
	"resource.k8s.io/v1beta2": {"DeviceClass", "ResourceClaim", "ResourceClaimTemplate", "ResourceSlice"},
	"resource.k8s.io/v1alpha3": {"DeviceClass", "DeviceTaintRule", "PodSchedulingContext", "ResourceClaim",
		"ResourceClaimTemplate", "ResourceSlice"},
	"resource.k8s.io/v1alpha2": {"PodSchedulingContext", "ResourceClaim", "ResourceClaimParameters",
		"ResourceClaimTemplate", "ResourceClass", "ResourceClassParameters", "ResourceSlice"},
	"resource.k8s.io/v1alpha1": {"PodScheduling", "ResourceClaim", "ResourceClaimTemplate", "ResourceClass"},

	"scheduling.k8s.io/v1":       {"PriorityClass"},
	"scheduling.k8s.io/v1beta1":  {"PriorityClass"},
	"scheduling.k8s.io/v1alpha1": {"PriorityClass", "Workload"},

	"settings.k8s.io/v1alpha1": {"PodPreset"},

	"storage.k8s.io/v1": {"CSIDriver", "CSINode", "CSIStorageCapacity", "StorageClass",
		"VolumeAttachment", "VolumeAttributesClass"},
	"storage.k8s.io/v1beta1": {"CSIDriver", "CSINode", "CSIStorageCapacity", "StorageClass",
		"VolumeAttachment", "VolumeAttributesClass"},
	"storage.k8s.io/v1alpha1": {"CSIStorageCapacity", "VolumeAttachment", "VolumeAttributesClass"},

	"storagemigration.k8s.io/v1beta1":  {"StorageVersionMigration"},
	"storagemigration.k8s.io/v1alpha1": {"StorageVersionMigration"},

	"metrics.k8s.io/v1beta1": {"NodeMetrics", "PodMetrics"},
}

// builtinLists is builtinListed by list identity: "apps/v1 DeploymentList"
// to its member kind, Deployment.
var builtinLists = func() map[string]string {
	set := map[string]string{}
	for apiVersion, kinds := range builtinListed {
		for _, k := range kinds {
			set[apiVersion+" "+k+"List"] = k
		}
	}
	return set
}()

// builtinList is true when apiVersion and kind are the exact identity of a
// typed list Kubernetes serves: one of the catalog, or the list of a kind the
// assessment's table serves at that version (a Gateway API route list).
func builtinList(apiVersion, kind string) bool {
	_, ok := builtinMember(apiVersion, kind)
	return ok
}

// builtinMember is the member kind of the typed list Kubernetes serves as
// apiVersion and kind (Deployment for apps/v1 DeploymentList), and whether
// it serves one.
func builtinMember(apiVersion, kind string) (string, bool) {
	if member, ok := builtinLists[apiVersion+" "+kind]; ok {
		return member, true
	}
	member, ok := cutListSuffix(kind)
	if !ok {
		return "", false
	}
	if _, served, ok := kubemap.Lookup(apiVersion, member); !ok || !served {
		return "", false
	}
	return member, true
}

// cutListSuffix is the member kind of a kind ending in List.
func cutListSuffix(kind string) (string, bool) {
	if len(kind) <= len("List") || kind[len(kind)-len("List"):] != "List" {
		return "", false
	}
	return kind[:len(kind)-len("List")], true
}
