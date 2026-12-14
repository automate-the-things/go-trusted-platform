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
	"k8s.io/client-go/discovery"
	fakediscovery "k8s.io/client-go/discovery/fake"
	fakedynamic "k8s.io/client-go/dynamic/fake"
	fakemetadata "k8s.io/client-go/metadata/fake"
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

func TestReadWritesStreamAndReadsSecretsAsMetadata(t *testing.T) {
	dyn := fakeClient(
		obj("v1", "Pod", "shop", "web-0", nil),
		obj("apps/v1", "Deployment", "shop", "web", nil),
	)
	// A Secret listed through the dynamic client would carry its data: the
	// reader must never ask for it there.
	dyn.PrependReactor("list", "secrets", func(kubetesting.Action) (bool, runtime.Object, error) {
		t.Fatal("Secrets listed with their data")
		return true, nil, nil
	})
	meta := fakeMetadata(&metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "shop", Annotations: map[string]string{
			lastApplied: `{"data":{"password":"c2VjcmV0"}}`, "team": "payments",
		}, ManagedFields: []metav1.ManagedFieldsEntry{{
			Manager: "kubectl", Operation: metav1.ManagedFieldsOperationApply, FieldsType: "FieldsV1",
			FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:data":{"f:password":{}}}`)},
		}}},
	})
	var out bytes.Buffer
	if err := Read(context.Background(), dyn, meta, []schema.GroupVersionResource{deployments, pods, secrets}, "", &out); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{`"kind":"Deployment"`, `"name":"web-0"`, `"kind":"Secret"`, `"name":"db"`, `"team":"payments"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("output lacks %s:\n%s", want, s)
		}
	}
	for _, leak := range []string{"c2VjcmV0", lastApplied, `"data"`, "managedFields", "f:password"} {
		if strings.Contains(s, leak) {
			t.Fatalf("output carries %s:\n%s", leak, s)
		}
	}
	if got := strings.Count(s, "\n---\n"); got != 3 {
		t.Fatalf("%d documents, want 3:\n%s", got, s)
	}
}

func fakeMetadata(objs ...runtime.Object) *fakemetadata.FakeMetadataClient {
	scheme := runtime.NewScheme()
	if err := metav1.AddMetaToScheme(scheme); err != nil {
		panic(err)
	}
	return fakemetadata.NewSimpleMetadataClient(scheme, objs...)
}

func TestReadFailsOnForbiddenList(t *testing.T) {
	meta := fakeMetadata()
	meta.PrependReactor("list", "secrets", func(kubetesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("forbidden")
	})
	err := Read(context.Background(), fakeClient(), meta, []schema.GroupVersionResource{secrets}, "shop", &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "list /v1, Resource=secrets") {
		t.Fatalf("got %v, want the list error naming secrets", err)
	}
	dyn := fakeClient()
	dyn.PrependReactor("list", "pods", func(kubetesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("forbidden")
	})
	err = Read(context.Background(), dyn, fakeMetadata(), []schema.GroupVersionResource{pods}, "shop", &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "list /v1, Resource=pods") {
		t.Fatalf("got %v, want the list error naming pods", err)
	}
}


// TestReadPagesLists serves each list in two pages: Read follows the continue token and writes both pages, for resources
// read whole and for Secrets read as metadata.
func TestReadPagesLists(t *testing.T) {
	podCalls, secretCalls := 0, 0
	dyn := fakeClient()
	dyn.PrependReactor("list", "pods", func(kubetesting.Action) (bool, runtime.Object, error) {
		podCalls++
		if podCalls > 2 {
			return true, nil, errors.New("pods listed past the last page")
		}
		list := &unstructured.UnstructuredList{Object: map[string]any{"apiVersion": "v1", "kind": "PodList"}}
		if podCalls == 1 {
			list.SetContinue("page2")
			list.Items = []unstructured.Unstructured{*obj("v1", "Pod", "shop", "web-0", nil)}
		} else {
			list.Items = []unstructured.Unstructured{*obj("v1", "Pod", "shop", "web-1", nil)}
		}
		return true, list, nil
	})
	meta := fakeMetadata()
	meta.PrependReactor("list", "secrets", func(kubetesting.Action) (bool, runtime.Object, error) {
		// The fake metadata client takes a metav1.List of
		// PartialObjectMetadata from its reactors.
		secretCalls++
		if secretCalls > 2 {
			return true, nil, errors.New("secrets listed past the last page")
		}
		item := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: "db-0", Namespace: "shop"}}
		list := &metav1.List{ListMeta: metav1.ListMeta{Continue: "page2"}}
		if secretCalls == 2 {
			item.Name, list.Continue = "db-1", ""
		}
		list.Items = []runtime.RawExtension{{Object: item}}
		return true, list, nil
	})
	var out bytes.Buffer
	if err := Read(context.Background(), dyn, meta, []schema.GroupVersionResource{pods, secrets}, "shop", &out); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{`"name":"web-0"`, `"name":"web-1"`, `"name":"db-0"`, `"name":"db-1"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("output lacks %s:\n%s", want, s)
		}
	}
	if podCalls != 2 || secretCalls != 2 {
		t.Fatalf("%d pod and %d secret list requests, want 2 each", podCalls, secretCalls)
	}
}

func TestDiscoverFailsOnPartialDiscovery(t *testing.T) {
	core := []*metav1.APIResourceList{
		{GroupVersion: "v1", APIResources: []metav1.APIResource{{Name: "pods", Namespaced: true, Kind: "Pod", Verbs: []string{"list"}}}},
	}
	whole := preferredDiscovery{FakeDiscovery: &fakediscovery.FakeDiscovery{Fake: &kubetesting.Fake{}}, lists: core}
	if lists, err := Discover(whole); err != nil || len(lists) != 1 {
		t.Fatalf("whole discovery: got %d lists, %v", len(lists), err)
	}
	partial := whole
	partial.err = &discovery.ErrGroupDiscoveryFailed{Groups: map[schema.GroupVersion]error{
		{Group: "metrics.k8s.io", Version: "v1beta1"}: errors.New("service unavailable"),
	}}
	if lists, err := Discover(partial); err == nil || lists != nil || !strings.Contains(err.Error(), "metrics.k8s.io") {
		t.Fatalf("partial discovery: got %d lists, %v; want an error naming the failed group and no lists", len(lists), err)
	}
}

// preferredDiscovery answers ServerPreferredResources with lists and err, as
// a server does when some groups fail discovery while others succeed.
type preferredDiscovery struct {
	*fakediscovery.FakeDiscovery
	lists []*metav1.APIResourceList
	err   error
}

func (p preferredDiscovery) ServerPreferredResources() ([]*metav1.APIResourceList, error) {
	return p.lists, p.err
}
