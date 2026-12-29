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

// Package nodeimage holds what a Kubernetes node image is made of (SPEC row
// kubernetes-node-image): one Recipe per supported Kubernetes minor, naming
// the upstream kubelet release and the SHA-256 of its binary for each
// architecture; and the kubelet's configuration file, kubeconfig and
// arguments, rendered from KubeletParams.
//
// The supported minors are at most three, consecutive, and none older than
// OldestMinor. A recipe is data only: it runs nothing and fetches nothing.
//
// The recipes are compiled only under the shared `kubernetes` build tag.
// Without it Recipes, Lookup and RenderKubeletConfig return ErrNotBuilt; the
// types, the errors and ParseMinor are the same in both tag states. No
// Kubernetes module is linked in either.
package nodeimage

// Recipe is what the node image of one Kubernetes minor is made of.
type Recipe struct {
	// Minor is the Kubernetes minor the image serves.
	Minor Minor
	// KubeletVersion is the upstream kubelet release, such as "v1.36.8".
	KubeletVersion string
	// Artifacts holds the kubelet binary of each architecture, one each.
	Artifacts []Artifact
	// PodCertificates reports whether the minor serves the stable pod
	// certificate API (PodCertificateRequest in certificates.k8s.io/v1).
	PodCertificates bool
}

// Artifact is one upstream binary and the digest it must have.
type Artifact struct {
	// Arch is the architecture as Go and upstream name it, such as "amd64".
	Arch string
	// URL is where upstream publishes the binary.
	URL string
	// SHA256 is the digest of the binary, 64 lower-case hexadecimal digits.
	SHA256 string
}

// KubeletParams is what the kubelet of one node is told. No field has a
// default: each function refuses an empty value among the fields it uses.
// A file is named by its absolute path in the guest.
type KubeletParams struct {
	// CRIEndpoint is the unix:// endpoint of the node agent's CRI service.
	CRIEndpoint string
	// NodeName is the node's name in the cluster, the one its client
	// certificate is issued for.
	NodeName string
	// APIServer is the https URL of the cluster's API server.
	APIServer string
	// ClusterCAFile holds the CA certificates that verify the API server and
	// the clients of the kubelet.
	ClusterCAFile string
	// ClientCertFile and ClientKeyFile are the kubelet's client certificate
	// and key.
	ClientCertFile string
	ClientKeyFile  string
	// ServingCertFile and ServingKeyFile are the kubelet's serving
	// certificate and key.
	ServingCertFile string
	ServingKeyFile  string
	// ClusterDomain is the cluster's DNS domain, ClusterDNS the IP addresses
	// of its DNS servers.
	ClusterDomain string
	ClusterDNS    []string
	// ConfigFile is where the output of RenderKubeletConfig is stored,
	// KubeconfigFile where that of RenderKubeconfig is.
	ConfigFile     string
	KubeconfigFile string
}
