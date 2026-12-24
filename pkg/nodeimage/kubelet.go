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

package nodeimage

import (
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// kubeletConfig is the part of upstream's KubeletConfiguration
// (kubelet.config.k8s.io/v1beta1) the node image sets. The fields have the
// same names in every recipe's minor. A field without omitempty is written
// also when it is false, so the document says what is off.
type kubeletConfig struct {
	APIVersion               string                `yaml:"apiVersion"`
	Kind                     string                `yaml:"kind"`
	ContainerRuntimeEndpoint string                `yaml:"containerRuntimeEndpoint"`
	Authentication           kubeletAuthentication `yaml:"authentication"`
	TLSCertFile              string                `yaml:"tlsCertFile"`
	TLSPrivateKeyFile        string                `yaml:"tlsPrivateKeyFile"`
	TLSMinVersion            string                `yaml:"tlsMinVersion"`
	RotateCertificates       bool                  `yaml:"rotateCertificates"`
	ServerTLSBootstrap       bool                  `yaml:"serverTLSBootstrap"`
	ClusterDomain            string                `yaml:"clusterDomain"`
	ClusterDNS               []string              `yaml:"clusterDNS"`
}

type kubeletAuthentication struct {
	Anonymous struct {
		Enabled bool `yaml:"enabled"`
	} `yaml:"anonymous"`
	X509 struct {
		ClientCAFile string `yaml:"clientCAFile"`
	} `yaml:"x509"`
}

// kubeconfig is the client configuration file of upstream, version v1.
type kubeconfig struct {
	APIVersion     string              `yaml:"apiVersion"`
	Kind           string              `yaml:"kind"`
	Clusters       []kubeconfigCluster `yaml:"clusters"`
	Users          []kubeconfigUser    `yaml:"users"`
	Contexts       []kubeconfigContext `yaml:"contexts"`
	CurrentContext string              `yaml:"current-context"`
}

type kubeconfigCluster struct {
	Name    string `yaml:"name"`
	Cluster struct {
		Server               string `yaml:"server"`
		CertificateAuthority string `yaml:"certificate-authority"`
	} `yaml:"cluster"`
}

type kubeconfigUser struct {
	Name string `yaml:"name"`
	User struct {
		ClientCertificate string `yaml:"client-certificate"`
		ClientKey         string `yaml:"client-key"`
	} `yaml:"user"`
}

type kubeconfigContext struct {
	Name    string `yaml:"name"`
	Context struct {
		Cluster string `yaml:"cluster"`
		User    string `yaml:"user"`
	} `yaml:"context"`
}

// RenderKubeletConfig returns the kubelet's configuration file. The CRI
// endpoint is its only runtime and image endpoint; the kubelet takes its
// serving certificate from files and requests none itself, refuses anonymous
// requests, reads no static Pods and accepts TLS 1.3 only.
func RenderKubeletConfig(p KubeletParams) ([]byte, error) {
	if err := checkEndpoint(p.CRIEndpoint); err != nil {
		return nil, err
	}
	if err := checkFiles(
		file{"ClusterCAFile", p.ClusterCAFile},
		file{"ServingCertFile", p.ServingCertFile},
		file{"ServingKeyFile", p.ServingKeyFile},
	); err != nil {
		return nil, err
	}
	if p.ClusterDomain == "" {
		return nil, &ParamError{Field: "ClusterDomain", Reason: "is empty"}
	}
	if !isDNSSubdomain(p.ClusterDomain) {
		return nil, &ParamError{Field: "ClusterDomain", Reason: fmt.Sprintf("%q is not a lower-case DNS subdomain", p.ClusterDomain)}
	}
	if len(p.ClusterDNS) == 0 {
		return nil, &ParamError{Field: "ClusterDNS", Reason: "is empty"}
	}
	for _, server := range p.ClusterDNS {
		if _, err := netip.ParseAddr(server); err != nil {
			return nil, &ParamError{Field: "ClusterDNS", Reason: fmt.Sprintf("%q is not an IP address", server)}
		}
	}
	c := kubeletConfig{
		APIVersion:               "kubelet.config.k8s.io/v1beta1",
		Kind:                     "KubeletConfiguration",
		ContainerRuntimeEndpoint: p.CRIEndpoint,
		TLSCertFile:              p.ServingCertFile,
		TLSPrivateKeyFile:        p.ServingKeyFile,
		TLSMinVersion:            "VersionTLS13",
		ClusterDomain:            p.ClusterDomain,
		ClusterDNS:               p.ClusterDNS,
	}
	c.Authentication.X509.ClientCAFile = p.ClusterCAFile
	return yaml.Marshal(c)
}

// RenderKubeconfig returns the file the kubelet reaches the API server with:
// it authenticates with the client certificate files, never with a token.
func RenderKubeconfig(p KubeletParams) ([]byte, error) {
	if p.APIServer == "" {
		return nil, &ParamError{Field: "APIServer", Reason: "is empty"}
	}
	u, err := url.Parse(p.APIServer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		// The value is left out: it may hold a password.
		return nil, &ParamError{Field: "APIServer", Reason: "is not an https URL of a host without credentials, query or fragment"}
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, &ParamError{Field: "APIServer", Reason: fmt.Sprintf("has port %s, which is not from 1 through 65535", port)}
		}
	}
	if err := checkFiles(
		file{"ClusterCAFile", p.ClusterCAFile},
		file{"ClientCertFile", p.ClientCertFile},
		file{"ClientKeyFile", p.ClientKeyFile},
	); err != nil {
		return nil, err
	}
	const cluster, user = "cluster", "kubelet"
	c := kubeconfig{
		APIVersion:     "v1",
		Kind:           "Config",
		Clusters:       []kubeconfigCluster{{Name: cluster}},
		Users:          []kubeconfigUser{{Name: user}},
		Contexts:       []kubeconfigContext{{Name: user}},
		CurrentContext: user,
	}
	c.Clusters[0].Cluster.Server = p.APIServer
	c.Clusters[0].Cluster.CertificateAuthority = p.ClusterCAFile
	c.Users[0].User.ClientCertificate = p.ClientCertFile
	c.Users[0].User.ClientKey = p.ClientKeyFile
	c.Contexts[0].Context.Cluster = cluster
	c.Contexts[0].Context.User = user
	return yaml.Marshal(c)
}

// KubeletArgs returns the kubelet's arguments: its two files and the node
// name. There is no bootstrap kubeconfig, so a kubelet without its client
// certificate does not start instead of asking for one.
func KubeletArgs(p KubeletParams) ([]string, error) {
	if err := checkFiles(
		file{"ConfigFile", p.ConfigFile},
		file{"KubeconfigFile", p.KubeconfigFile},
	); err != nil {
		return nil, err
	}
	if p.NodeName == "" {
		return nil, &ParamError{Field: "NodeName", Reason: "is empty"}
	}
	// The kubelet registers the name also as the value of the node's
	// kubernetes.io/hostname label, which holds less than a DNS name.
	if len(p.NodeName) > maxLabelValue || !isDNSSubdomain(p.NodeName) {
		return nil, &ParamError{Field: "NodeName", Reason: fmt.Sprintf("%q is not a lower-case DNS subdomain of at most %d characters", p.NodeName, maxLabelValue)}
	}
	return []string{
		"--config=" + p.ConfigFile,
		"--kubeconfig=" + p.KubeconfigFile,
		"--hostname-override=" + p.NodeName,
	}, nil
}

// maxLabelValue is the length limit of a Kubernetes label value.
const maxLabelValue = 63

// maxDNSName is the length limit of a DNS name in its text form.
const maxDNSName = 253

// dnsSubdomain matches dot-separated DNS labels of at most 63 characters, in
// the lower case Kubernetes requires.
var dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// isDNSSubdomain reports whether name is a lower-case DNS subdomain.
func isDNSSubdomain(name string) bool {
	return len(name) <= maxDNSName && dnsSubdomain.MatchString(name)
}

// checkEndpoint refuses an endpoint that is not unix:// and the absolute path
// of a socket. The path must read the same as a URL and as a file name, so
// the kubelet dials what is written.
func checkEndpoint(endpoint string) error {
	if endpoint == "" {
		return &EndpointError{Reason: "is empty"}
	}
	socket, ok := strings.CutPrefix(endpoint, "unix://")
	if !ok {
		return &EndpointError{Endpoint: endpoint, Reason: "is not a unix:// endpoint"}
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Path != socket || socket == "/" || !isCleanAbs(socket) {
		return &EndpointError{Endpoint: endpoint, Reason: "does not name a socket by its absolute path"}
	}
	return nil
}

// file is a parameter that names a file in the guest.
type file struct{ field, path string }

// checkFiles refuses the first file that is not named by a clean absolute
// path: the kubelet resolves a relative one against a directory of its own.
func checkFiles(files ...file) error {
	for _, f := range files {
		if f.path == "" {
			return &ParamError{Field: f.field, Reason: "is empty"}
		}
		if !isCleanAbs(f.path) {
			return &ParamError{Field: f.field, Reason: fmt.Sprintf("%q is not a clean absolute path", f.path)}
		}
	}
	return nil
}

// isCleanAbs reports whether p is a clean absolute path of the guest, which
// is Linux whatever the build host is.
func isCleanAbs(p string) bool { return path.IsAbs(p) && path.Clean(p) == p }
