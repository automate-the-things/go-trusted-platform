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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
)

// Redacted replaces every value of a Secret: assess needs a Secret's shape,
// never its contents.
const Redacted = "REDACTED"

// skipped are resources that are not workload state.
var skipped = map[string]bool{"events": true, "componentstatuses": true}

// Discover returns the server's preferred resource lists. A group that fails
// discovery while others succeed is skipped, as kubectl does.
func Discover(disc discovery.DiscoveryInterface) ([]*metav1.APIResourceList, error) {
	lists, err := disc.ServerPreferredResources()
	if err != nil && len(lists) == 0 {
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
// separated by "---" lines. Secret values are redacted. A resource the
// kubeconfig may not list is an error: a partial read would assess as whole.
func Read(ctx context.Context, dyn dynamic.Interface, gvrs []schema.GroupVersionResource, namespace string, w io.Writer) error {
	for _, gvr := range gvrs {
		list, err := dyn.Resource(gvr).Namespace(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return fmt.Errorf("list %s: %w", gvr, err)
		}
		for i := range list.Items {
			obj := &list.Items[i]
			if obj.GetKind() == "" {
				obj.SetAPIVersion(list.GetAPIVersion())
				obj.SetKind(strings.TrimSuffix(list.GetKind(), "List"))
			}
			if gvr.Group == "" && gvr.Resource == "secrets" {
				redact(obj)
			}
			data, err := json.Marshal(obj.Object)
			if err != nil {
				return fmt.Errorf("encode %s %s: %w", gvr, obj.GetName(), err)
			}
			if _, err := fmt.Fprintf(w, "%s\n---\n", data); err != nil {
				return err
			}
		}
	}
	return nil
}

func redact(obj *unstructured.Unstructured) {
	for _, field := range []string{"data", "stringData"} {
		values, ok := obj.Object[field].(map[string]any)
		if !ok {
			continue
		}
		for k := range values {
			values[k] = Redacted
		}
	}
	if ann := obj.GetAnnotations(); ann != nil {
		delete(ann, "kubectl.kubernetes.io/last-applied-configuration")
		obj.SetAnnotations(ann)
	}
}
