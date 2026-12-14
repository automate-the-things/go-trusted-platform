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

package reader

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakedynamic "k8s.io/client-go/dynamic/fake"
	kubetesting "k8s.io/client-go/testing"
)

var (
	pods        = schema.GroupVersionResource{Version: "v1", Resource: "pods"}
	secrets     = schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
	namespaces  = schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}
	deployments = schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}
)

func obj(apiVersion, kind, ns, name string, extra map[string]any) *unstructured.Unstructured {
	o := map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata":   map[string]any{"name": name, "namespace": ns},
	}
	for k, v := range extra {
		o[k] = v
	}
	return &unstructured.Unstructured{Object: o}
}

func TestResourcesListableTopLevelOnly(t *testing.T) {
	list := []string{"list", "get"}
	lists := []*metav1.APIResourceList{
		{GroupVersion: "v1", APIResources: []metav1.APIResource{
			{Name: "pods", Namespaced: true, Kind: "Pod", Verbs: list},
			{Name: "pods/log", Namespaced: true, Kind: "Pod", Verbs: []string{"get"}},
			{Name: "events", Namespaced: true, Kind: "Event", Verbs: list},
			{Name: "namespaces", Kind: "Namespace", Verbs: list},
			{Name: "bindings", Namespaced: true, Kind: "Binding", Verbs: []string{"create"}},
		}},
		{GroupVersion: "apps/v1", APIResources: []metav1.APIResource{
			{Name: "deployments", Namespaced: true, Kind: "Deployment", Verbs: list},
		}},
	}
	all := Resources(lists, false)
	if got, want := strings.Join(names(all), " "), "/v1/namespaces /v1/pods apps/v1/deployments"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	ns := Resources(lists, true)
	if got, want := strings.Join(names(ns), " "), "/v1/pods apps/v1/deployments"; got != want {
		t.Fatalf("namespaced: got %s, want %s", got, want)
	}
}

func names(gvrs []schema.GroupVersionResource) []string {
	var s []string
	for _, g := range gvrs {
		s = append(s, g.Group+"/"+g.Version+"/"+g.Resource)
	}
	return s
}

func fakeClient(objs ...runtime.Object) *fakedynamic.FakeDynamicClient {
	return fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		pods: "PodList", secrets: "SecretList", namespaces: "NamespaceList", deployments: "DeploymentList",
	}, objs...)
}

func TestReadWritesStreamAndRedactsSecrets(t *testing.T) {
	dyn := fakeClient(
		obj("v1", "Pod", "shop", "web-0", nil),
		obj("apps/v1", "Deployment", "shop", "web", nil),
		obj("v1", "Secret", "shop", "db", map[string]any{"data": map[string]any{"password": "c2VjcmV0"}}),
	)
	var out bytes.Buffer
	if err := Read(context.Background(), dyn, []schema.GroupVersionResource{deployments, pods, secrets}, "", &out); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{`"kind":"Deployment"`, `"name":"web-0"`, `"password":"` + Redacted + `"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("output lacks %s:\n%s", want, s)
		}
	}
	if strings.Contains(s, "c2VjcmV0") {
		t.Fatalf("secret value leaked:\n%s", s)
	}
	if got := strings.Count(s, "\n---\n"); got != 3 {
		t.Fatalf("%d documents, want 3:\n%s", got, s)
	}
}

func TestReadFailsOnForbiddenList(t *testing.T) {
	dyn := fakeClient()
	dyn.PrependReactor("list", "secrets", func(kubetesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("forbidden")
	})
	err := Read(context.Background(), dyn, []schema.GroupVersionResource{secrets}, "shop", &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "list /v1, Resource=secrets") {
		t.Fatalf("got %v, want the list error naming secrets", err)
	}
}
