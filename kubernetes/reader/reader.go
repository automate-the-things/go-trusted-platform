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

// Package reader reads every listable object of a live cluster for
// `platformctl kube` (SPEC row kubernetes-commands). It is the only code that
// links the Kubernetes client libraries, in this nested module, so
// platformctl and platformd never do: platformctl runs the
// platformctl-kube-reader binary and reads its output as manifests.
package reader

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/metadata"
)

// lastApplied is the annotation kubectl apply writes: on a Secret it holds the
// applied data, so the reader never writes it.
const lastApplied = "kubectl.kubernetes.io/last-applied-configuration"

// pageSize is the number of objects one list request asks for: a large
// cluster is read in pages, never in one response.
const pageSize = 500

// skipped are resources that are not workload state.
var skipped = map[string]bool{"events": true, "componentstatuses": true}

// Discover returns the server's preferred resource lists. A group that fails
// discovery fails the read, even when others succeed: a cluster read without
// that group's resources would assess as whole.
func Discover(disc discovery.DiscoveryInterface) ([]*metav1.APIResourceList, error) {
	lists, err := disc.ServerPreferredResources()
	if err != nil {
		return nil, fmt.Errorf("discover resources: %w", err)
	}
	return lists, nil
}

// Resources returns the listable top-level resources of the lists, in a
// stable order; with namespaced, only namespaced ones.
func Resources(lists []*metav1.APIResourceList, namespaced bool) []schema.GroupVersionResource {
	var gvrs []schema.GroupVersionResource
	for _, list := range lists {
		gv, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil {
			continue
		}
		for _, r := range list.APIResources {
			if strings.Contains(r.Name, "/") || skipped[r.Name] || !hasVerb(r, "list") {
				continue
			}
			if namespaced && !r.Namespaced {
				continue
			}
			gvrs = append(gvrs, gv.WithResource(r.Name))
		}
	}
	sort.Slice(gvrs, func(i, j int) bool { return gvrs[i].String() < gvrs[j].String() })
	return gvrs
}

func hasVerb(r metav1.APIResource, verb string) bool {
	for _, v := range r.Verbs {
		if v == verb {
			return true
		}
	}
	return false
}

// Read writes every object of the given resources as a JSON document stream
// separated by "---" lines, listing pageSize objects per request. Secrets are
// listed through meta as metadata only (PartialObjectMetadata), so their
// values never reach the reader; the last-applied annotation, which holds the
// applied data, and managedFields, which name the data keys, are dropped. The
// kubeconfig still needs `list` on Secrets, and RBAC has no metadata-only
// verb: a role that may list Secrets may also read their data, so it is this
// reader, not the role, that keeps to metadata. A resource the kubeconfig may
// not list is an error: a partial read would assess as whole.
func Read(ctx context.Context, dyn dynamic.Interface, meta metadata.Interface, gvrs []schema.GroupVersionResource, namespace string, w io.Writer) error {
	for _, gvr := range gvrs {
		if gvr.Group == "" && gvr.Resource == "secrets" {
			if err := readSecretMetadata(ctx, meta, gvr, namespace, w); err != nil {
				return err
			}
			continue
		}
		opts := metav1.ListOptions{Limit: pageSize}
		for {
			list, err := dyn.Resource(gvr).Namespace(namespace).List(ctx, opts)
			if err != nil {
				return fmt.Errorf("list %s: %w", gvr, err)
			}
			for i := range list.Items {
				obj := &list.Items[i]
				if obj.GetKind() == "" {
					obj.SetAPIVersion(list.GetAPIVersion())
					obj.SetKind(strings.TrimSuffix(list.GetKind(), "List"))
				}
				if err := writeDoc(w, gvr, obj.GetName(), obj.Object); err != nil {
					return err
				}
			}
			if opts.Continue = list.GetContinue(); opts.Continue == "" {
				break
			}
		}
	}
	return nil
}

func readSecretMetadata(ctx context.Context, meta metadata.Interface, gvr schema.GroupVersionResource, namespace string, w io.Writer) error {
	opts := metav1.ListOptions{Limit: pageSize}
	for {
		list, err := meta.Resource(gvr).Namespace(namespace).List(ctx, opts)
		if err != nil {
			return fmt.Errorf("list %s: %w", gvr, err)
		}
		for i := range list.Items {
			m := list.Items[i].ObjectMeta.DeepCopy()
			delete(m.Annotations, lastApplied)
			m.ManagedFields = nil
			fields, err := runtime.DefaultUnstructuredConverter.ToUnstructured(m)
			if err != nil {
				return fmt.Errorf("encode %s %s: %w", gvr, m.Name, err)
			}
			obj := map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": fields}
			if err := writeDoc(w, gvr, m.Name, obj); err != nil {
				return err
			}
		}
		if opts.Continue = list.Continue; opts.Continue == "" {
			return nil
		}
	}
}

func writeDoc(w io.Writer, gvr schema.GroupVersionResource, name string, obj map[string]any) error {
	data, err := json.Marshal(obj)
	if err != nil {
		return fmt.Errorf("encode %s %s: %w", gvr, name, err)
	}
	_, err = fmt.Fprintf(w, "%s\n---\n", data)
	return err
}
