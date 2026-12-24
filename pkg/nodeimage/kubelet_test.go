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
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func testParams() KubeletParams {
	return KubeletParams{
		CRIEndpoint:     "unix:///run/node/cri.sock",
		NodeName:        "node-1",
		APIServer:       "https://api.cluster.example:6443",
		ClusterCAFile:   "/run/kube/ca.crt",
		ClientCertFile:  "/run/kube/client.crt",
		ClientKeyFile:   "/run/kube/client.key",
		ServingCertFile: "/run/kube/serving.crt",
		ServingKeyFile:  "/run/kube/serving.key",
		ClusterDomain:   "cluster.example",
		ClusterDNS:      []string{"10.96.0.10", "fd00::a"},
		ConfigFile:      "/etc/kube/kubelet.yaml",
		KubeconfigFile:  "/run/kube/kubeconfig",
	}
}

// decode reads a rendered document back as the plain map its reader sees.
func decode(t *testing.T, doc []byte, err error) map[string]any {
	t.Helper()
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(doc, &m); err != nil {
		t.Fatalf("decode: %v\n%s", err, doc)
	}
	return m
}

// refusal is a change to valid parameters that must be refused with a
// ParamError naming the field.
type refusal struct {
	field  string
	change func(*KubeletParams)
}

func checkRefused(t *testing.T, cases []refusal, render func(KubeletParams) error) {
	t.Helper()
	for _, c := range cases {
		p := testParams()
		c.change(&p)
		var pe *ParamError
		if err := render(p); !errors.As(err, &pe) || pe.Field != c.field {
			t.Errorf("%s changed: %v, want a ParamError for it", c.field, err)
		}
	}
}

// The runtime endpoint is the one passed in, and the document names no other
// runtime or image endpoint.
func TestRenderKubeletConfig_CRIEndpointOnly(t *testing.T) {
	p := testParams()
	doc, err := RenderKubeletConfig(p)
	m := decode(t, doc, err)

	if got := m["containerRuntimeEndpoint"]; got != p.CRIEndpoint {
		t.Errorf("containerRuntimeEndpoint = %v, want %q", got, p.CRIEndpoint)
	}
	for key := range m {
		if key != "containerRuntimeEndpoint" && strings.HasSuffix(key, "Endpoint") {
			t.Errorf("the document sets %s", key)
		}
	}
	if n := strings.Count(string(doc), "unix:"); n != 1 {
		t.Errorf("%d unix endpoints, want one:\n%s", n, doc)
	}
	if m["apiVersion"] != "kubelet.config.k8s.io/v1beta1" || m["kind"] != "KubeletConfiguration" {
		t.Errorf("apiVersion, kind = %v, %v", m["apiVersion"], m["kind"])
	}
	if m["clusterDomain"] != p.ClusterDomain || !reflect.DeepEqual(m["clusterDNS"], []any{"10.96.0.10", "fd00::a"}) {
		t.Errorf("clusterDomain, clusterDNS = %v, %v", m["clusterDomain"], m["clusterDNS"])
	}
}

func TestRenderKubeletConfig_RefusesEmptyOrNonUnixEndpoint(t *testing.T) {
	for _, endpoint := range []string{
		"",
		"unix://",
		"unix:///",
		"/run/node/cri.sock",
		"unix:/run/node/cri.sock",
		"unix://run/node/cri.sock",
		"unix:///run/../cri.sock",
		"unix:///run/cri.sock?a=b",
		"unix:///run/cri.sock#a",
		"unix:///run/%63ri.sock",
		"tcp://127.0.0.1:1234",
		"npipe:////./pipe/runtime",
		"http:///run/node/cri.sock",
	} {
		p := testParams()
		p.CRIEndpoint = endpoint
		doc, err := RenderKubeletConfig(p)
		var ee *EndpointError
		if !errors.As(err, &ee) || ee.Endpoint != endpoint || ee.Reason == "" {
			t.Errorf("%q: %v, want an EndpointError with the endpoint", endpoint, err)
		}
		if doc != nil {
			t.Errorf("%q: a document beside the error", endpoint)
		}
	}
}

// The kubelet gets its certificates as files: it neither requests nor rotates
// one, serves no anonymous request, reads no static Pod and speaks TLS 1.3.
func TestRenderKubeletConfig_NoKubeletCertificateBootstrap(t *testing.T) {
	p := testParams()
	doc, err := RenderKubeletConfig(p)
	m := decode(t, doc, err)

	for key, want := range map[string]any{
		"rotateCertificates": false,
		"serverTLSBootstrap": false,
		"tlsMinVersion":      "VersionTLS13",
		"tlsCertFile":        p.ServingCertFile,
		"tlsPrivateKeyFile":  p.ServingKeyFile,
		"authentication": map[string]any{
			"anonymous": map[string]any{"enabled": false},
			"x509":      map[string]any{"clientCAFile": p.ClusterCAFile},
		},
	} {
		if got, ok := m[key]; !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %v (set %t), want %v", key, got, ok, want)
		}
	}
	for key := range m {
		if strings.HasPrefix(key, "staticPod") {
			t.Errorf("the document sets %s", key)
		}
	}

	checkRefused(t, []refusal{
		{"ServingCertFile", func(p *KubeletParams) { p.ServingCertFile = "" }},
		{"ServingCertFile", func(p *KubeletParams) { p.ServingCertFile = "serving.crt" }},
		{"ServingKeyFile", func(p *KubeletParams) { p.ServingKeyFile = "" }},
		{"ClusterCAFile", func(p *KubeletParams) { p.ClusterCAFile = "" }},
		{"ClusterDomain", func(p *KubeletParams) { p.ClusterDomain = "" }},
		{"ClusterDomain", func(p *KubeletParams) { p.ClusterDomain = "cluster..example" }},
		{"ClusterDomain", func(p *KubeletParams) { p.ClusterDomain = "cluster example" }},
		{"ClusterDomain", func(p *KubeletParams) { p.ClusterDomain = "cluster_1.example" }},
		{"ClusterDomain", func(p *KubeletParams) { p.ClusterDomain = ".cluster.example" }},
		{"ClusterDomain", func(p *KubeletParams) { p.ClusterDomain = "cluster-.example" }},
		{"ClusterDomain", func(p *KubeletParams) { p.ClusterDomain = strings.Repeat("c", 64) + ".example" }},
		{"ClusterDomain", func(p *KubeletParams) { p.ClusterDomain = strings.Repeat("c.", 126) + "cc" }},
		{"ClusterDNS", func(p *KubeletParams) { p.ClusterDNS = nil }},
		{"ClusterDNS", func(p *KubeletParams) { p.ClusterDNS = []string{"10.96.0.10", ""} }},
	}, func(p KubeletParams) error { _, err := RenderKubeletConfig(p); return err })

	for _, domain := range []string{"local", strings.Repeat("c", 63) + ".example", strings.Repeat("c.", 126) + "c"} {
		p := testParams()
		p.ClusterDomain = domain
		if _, err := RenderKubeletConfig(p); err != nil {
			t.Errorf("cluster domain %q: %v", domain, err)
		}
	}
}

func TestKubeletArgs_NoBootstrapKubeconfig(t *testing.T) {
	args, err := KubeletArgs(testParams())
	if err != nil {
		t.Fatal(err)
	}
	// The whole list: neither --bootstrap-kubeconfig nor a flag that
	// overrides the configuration file.
	want := []string{
		"--config=/etc/kube/kubelet.yaml",
		"--kubeconfig=/run/kube/kubeconfig",
		"--hostname-override=node-1",
	}
	if !slices.Equal(args, want) {
		t.Errorf("args = %q, want %q", args, want)
	}

	checkRefused(t, []refusal{
		{"ConfigFile", func(p *KubeletParams) { p.ConfigFile = "" }},
		{"KubeconfigFile", func(p *KubeletParams) { p.KubeconfigFile = "" }},
		{"KubeconfigFile", func(p *KubeletParams) { p.KubeconfigFile = "kubeconfig" }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = "" }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = "Node-1" }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = "node-1 " }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = "node_1" }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = "node 1" }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = "node-1\n" }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = "-node" }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = "node-" }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = "node..example" }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = "node.example." }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = strings.Repeat("n", 64) }},
		{"NodeName", func(p *KubeletParams) { p.NodeName = strings.Repeat("n", 32) + "." + strings.Repeat("n", 31) }},
	}, func(p KubeletParams) error { _, err := KubeletArgs(p); return err })

	for _, name := range []string{"1", "node-1.cluster.example", strings.Repeat("n", 63)} {
		p := testParams()
		p.NodeName = name
		if _, err := KubeletArgs(p); err != nil {
			t.Errorf("node name %q: %v", name, err)
		}
	}
}

// The kubeconfig authenticates with the client certificate files and nothing
// else, a token least of all.
func TestRenderKubeconfig_ClientCertificateFiles(t *testing.T) {
	p := testParams()
	doc, err := RenderKubeconfig(p)
	got := decode(t, doc, err)

	want := map[string]any{
		"apiVersion": "v1",
		"kind":       "Config",
		"clusters": []any{map[string]any{
			"name":    "cluster",
			"cluster": map[string]any{"server": p.APIServer, "certificate-authority": p.ClusterCAFile},
		}},
		"users": []any{map[string]any{
			"name": "kubelet",
			"user": map[string]any{"client-certificate": p.ClientCertFile, "client-key": p.ClientKeyFile},
		}},
		"contexts": []any{map[string]any{
			"name":    "kubelet",
			"context": map[string]any{"cluster": "cluster", "user": "kubelet"},
		}},
		"current-context": "kubelet",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("kubeconfig = %v\nwant %v", got, want)
	}
	if strings.Contains(string(doc), "token") {
		t.Errorf("the kubeconfig names a token:\n%s", doc)
	}

	checkRefused(t, []refusal{
		{"APIServer", func(p *KubeletParams) { p.APIServer = "" }},
		{"APIServer", func(p *KubeletParams) { p.APIServer = "http://api.cluster.example" }},
		{"APIServer", func(p *KubeletParams) { p.APIServer = "https://" }},
		{"APIServer", func(p *KubeletParams) { p.APIServer = "https://user:secret@api.cluster.example" }},
		{"APIServer", func(p *KubeletParams) { p.APIServer = "https://api.cluster.example:0" }},
		{"APIServer", func(p *KubeletParams) { p.APIServer = "https://api.cluster.example:65536" }},
		{"APIServer", func(p *KubeletParams) { p.APIServer = "https://[fd00::1]:99999999999999999999" }},
		{"APIServer", func(p *KubeletParams) { p.APIServer = "https://api.cluster.example:https" }},
		{"ClusterCAFile", func(p *KubeletParams) { p.ClusterCAFile = "" }},
		{"ClientCertFile", func(p *KubeletParams) { p.ClientCertFile = "" }},
		{"ClientKeyFile", func(p *KubeletParams) { p.ClientKeyFile = "" }},
		{"ClientKeyFile", func(p *KubeletParams) { p.ClientKeyFile = "/run/kube/../client.key" }},
	}, func(p KubeletParams) error { _, err := RenderKubeconfig(p); return err })

	for _, server := range []string{"https://api.cluster.example", "https://api.cluster.example:1", "https://[fd00::1]:65535"} {
		p := testParams()
		p.APIServer = server
		if _, err := RenderKubeconfig(p); err != nil {
			t.Errorf("API server %q: %v", server, err)
		}
	}
}
