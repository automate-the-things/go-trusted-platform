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

// Package nodes takes a node of a cluster out of service and waits for one to
// come into service, for the upgrade of a cluster (SPEC row
// kubernetes-upgrade). It reads and patches nodes, lists Pods and creates
// evictions, and needs no other right in the cluster.
package nodes

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
)

// pollInterval is the time between two looks at the cluster, and between two
// tries of an eviction that a disruption budget refused.
const pollInterval = 2 * time.Second

// DrainBlockedError is a drain that reached its time limit. Pods are the
// "namespace/name" of those still on the node.
type DrainBlockedError struct {
	Node string
	Pods []string
}

func (e *DrainBlockedError) Error() string {
	return fmt.Sprintf("node %q is not drained in the time limit: still on it: %s", e.Node, strings.Join(e.Pods, ", "))
}

// UnmanagedPodError is a drain refused because no controller would create the
// Pods again elsewhere. Pods are their "namespace/name".
type UnmanagedPodError struct {
	Node string
	Pods []string
}

func (e *UnmanagedPodError) Error() string {
	return fmt.Sprintf("node %q has Pods without a controller, which an eviction would lose: %s", e.Node, strings.Join(e.Pods, ", "))
}

// Cordon marks the node unschedulable. A node that is cordoned stays so.
func Cordon(ctx context.Context, client kubernetes.Interface, node string) error {
	patch := []byte(`{"spec":{"unschedulable":true}}`)
	if _, err := client.CoreV1().Nodes().Patch(ctx, node, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("cordon node %q: %w", node, err)
	}
	return nil
}

// Drain evicts the Pods of a cordoned node and returns when they are gone. It
// leaves the Pods of DaemonSets and mirror Pods, which belong to the node. A
// Pod without a controller fails it with an *UnmanagedPodError before anything
// is evicted. An eviction that a disruption budget refuses is tried again
// until the timeout, which fails the drain with a *DrainBlockedError. The node
// stays cordoned, and no Pod is ever deleted other than by its eviction.
func Drain(ctx context.Context, client kubernetes.Interface, node string, timeout time.Duration) error {
	limited, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// The Pods of a node that does not exist are an empty list, and a node
	// that takes new Pods is never drained.
	n, err := client.CoreV1().Nodes().Get(limited, node, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("drain node %q: %w", node, err)
	}
	if !n.Spec.Unschedulable {
		return fmt.Errorf("drain node %q: it is not cordoned", node)
	}

	var left []string
	err = wait.PollUntilContextCancel(limited, pollInterval, true, func(ctx context.Context) (bool, error) {
		pods, err := podsToMove(ctx, client, node)
		if err != nil {
			return false, err
		}
		left = podNames(pods)
		return len(pods) == 0, evict(ctx, client, pods)
	})
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) && limited.Err() != nil && ctx.Err() == nil && len(left) > 0 {
		return &DrainBlockedError{Node: node, Pods: left}
	}
	return fmt.Errorf("drain node %q: %w", node, err)
}

// podsToMove is every Pod that must leave the node, those already going
// included.
func podsToMove(ctx context.Context, client kubernetes.Interface, node string) ([]corev1.Pod, error) {
	list, err := client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
		FieldSelector: fields.OneTermEqualSelector("spec.nodeName", node).String(),
	})
	if err != nil {
		return nil, fmt.Errorf("list its Pods: %w", err)
	}
	var move, unmanaged []corev1.Pod
	for _, pod := range list.Items {
		if _, mirror := pod.Annotations[corev1.MirrorPodAnnotationKey]; mirror {
			continue
		}
		controller := metav1.GetControllerOf(&pod)
		switch {
		case controller != nil && isDaemonSet(controller):
			continue
		case controller == nil && pod.DeletionTimestamp == nil:
			unmanaged = append(unmanaged, pod)
		default:
			move = append(move, pod)
		}
	}
	if len(unmanaged) > 0 {
		return nil, &UnmanagedPodError{Node: node, Pods: podNames(unmanaged)}
	}
	return move, nil
}

func isDaemonSet(owner *metav1.OwnerReference) bool {
	gv, err := schema.ParseGroupVersion(owner.APIVersion)
	return err == nil && gv.Group == appsv1.GroupName && owner.Kind == "DaemonSet"
}

// evict asks once for the eviction of each Pod that is not going yet. A
// refusal that may pass is not an error: the Pod is still there at the next
// look.
func evict(ctx context.Context, client kubernetes.Interface, pods []corev1.Pod) error {
	for _, pod := range pods {
		if pod.DeletionTimestamp != nil {
			continue
		}
		// The UID keeps the eviction from a new Pod of the same name, which
		// may run on another node. The API server answers it with a conflict.
		err := client.PolicyV1().Evictions(pod.Namespace).Evict(ctx, &policyv1.Eviction{
			ObjectMeta:    metav1.ObjectMeta{Namespace: pod.Namespace, Name: pod.Name},
			DeleteOptions: metav1.NewPreconditionDeleteOptions(string(pod.UID)),
		})
		if err != nil && !apierrors.IsTooManyRequests(err) && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			return fmt.Errorf("evict Pod %s/%s: %w", pod.Namespace, pod.Name, err)
		}
	}
	return nil
}

func podNames(pods []corev1.Pod) []string {
	names := make([]string, 0, len(pods))
	for _, pod := range pods {
		names = append(names, pod.Namespace+"/"+pod.Name)
	}
	return names
}

// WaitReady returns when the node has joined the cluster and is Ready. At the
// timeout it fails with an error that wraps context.DeadlineExceeded and says
// what the node was last seen as.
func WaitReady(ctx context.Context, client kubernetes.Interface, node string, timeout time.Duration) error {
	limited, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	seen := "it was not read"
	err := wait.PollUntilContextCancel(limited, pollInterval, true, func(ctx context.Context) (bool, error) {
		n, err := client.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			seen = "it has not joined"
			return false, nil
		}
		if err != nil {
			return false, err
		}
		seen = "it has no Ready condition"
		for _, c := range n.Status.Conditions {
			if c.Type == corev1.NodeReady {
				seen = fmt.Sprintf("Ready is %s (%s)", c.Status, c.Reason)
				return c.Status == corev1.ConditionTrue, nil
			}
		}
		return false, nil
	})
	if err != nil {
		return fmt.Errorf("wait until node %q is Ready: %s: %w", node, seen, err)
	}
	return nil
}
