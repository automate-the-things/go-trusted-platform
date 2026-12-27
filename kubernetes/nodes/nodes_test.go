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

package nodes

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	kubetesting "k8s.io/client-go/testing"
)

const testNode = "worker-1"

var (
	podResource  = corev1.SchemeGroupVersion.WithResource("pods")
	nodeResource = corev1.SchemeGroupVersion.WithResource("nodes")
)

// cluster is a fake API server that answers what the fake clientset does not:
// a list by node name, and evictions.
type cluster struct {
	*fake.Clientset
	t *testing.T
	// onEvict decides an eviction; nil removes the Pod at once.
	onEvict func(pod *corev1.Pod) error
	// evictions are the Pods an eviction was asked for, in order.
	evictions []string
}

func newCluster(t *testing.T, objs ...runtime.Object) *cluster {
	t.Helper()
	c := &cluster{Clientset: fake.NewClientset(objs...), t: t}
	c.PrependReactor("list", "pods", func(a kubetesting.Action) (bool, runtime.Object, error) {
		obj, err := c.Tracker().List(podResource, corev1.SchemeGroupVersion.WithKind("Pod"), a.GetNamespace())
		if err != nil {
			return true, nil, err
		}
		selector := a.(kubetesting.ListAction).GetListRestrictions().Fields
		out := &corev1.PodList{}
		for _, pod := range obj.(*corev1.PodList).Items {
			if selector.Matches(fields.Set{"spec.nodeName": pod.Spec.NodeName}) {
				out.Items = append(out.Items, pod)
			}
		}
		return true, out, nil
	})
	c.PrependReactor("create", "pods", func(a kubetesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		eviction := a.(kubetesting.CreateAction).GetObject().(*policyv1.Eviction)
		c.evictions = append(c.evictions, eviction.Namespace+"/"+eviction.Name)
		obj, err := c.Tracker().Get(podResource, eviction.Namespace, eviction.Name)
		if err != nil {
			return true, nil, err
		}
		pod := obj.(*corev1.Pod)
		if o := eviction.DeleteOptions; o == nil || o.Preconditions == nil || o.Preconditions.UID == nil || *o.Preconditions.UID != pod.UID {
			t.Errorf("the eviction of %s does not name the UID of the Pod that was listed", pod.Name)
		}
		if c.onEvict == nil {
			c.remove(pod)
			return true, nil, nil
		}
		return true, nil, c.onEvict(pod)
	})
	return c
}

func (c *cluster) remove(pod *corev1.Pod) {
	if err := c.Tracker().Delete(podResource, pod.Namespace, pod.Name); err != nil {
		c.t.Errorf("remove Pod %s: %v", pod.Name, err)
	}
}

// terminate marks the Pod as going and removes it after the grace period.
func (c *cluster) terminate(pod *corev1.Pod, grace time.Duration) {
	pod = pod.DeepCopy()
	now := metav1.Now()
	pod.DeletionTimestamp = &now
	if err := c.Tracker().Update(podResource, pod, pod.Namespace); err != nil {
		c.t.Errorf("terminate Pod %s: %v", pod.Name, err)
	}
	time.AfterFunc(grace, func() { c.remove(pod) })
}

func (c *cluster) checkEvictions(want ...string) {
	c.t.Helper()
	if !slices.Equal(c.evictions, want) {
		c.t.Errorf("evictions: got %v, want %v", c.evictions, want)
	}
}

// checkNoDelete fails when a delete call was made, whatever it was for.
func (c *cluster) checkNoDelete() {
	c.t.Helper()
	for _, a := range c.Actions() {
		if strings.HasPrefix(a.GetVerb(), "delete") {
			c.t.Errorf("a %s call was made for %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
}

func (c *cluster) checkCordoned() {
	c.t.Helper()
	obj, err := c.Tracker().Get(nodeResource, "", testNode)
	if err != nil {
		c.t.Fatal(err)
	}
	if !obj.(*corev1.Node).Spec.Unschedulable {
		c.t.Error("the node is not cordoned")
	}
}

func newNode(cordoned bool) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: testNode},
		Spec:       corev1.NodeSpec{Unschedulable: cordoned},
	}
}

func newPod(name, controllerKind string) *corev1.Pod {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name, UID: types.UID("uid-of-" + name)},
		Spec:       corev1.PodSpec{NodeName: testNode},
	}
	if controllerKind != "" {
		controller := true
		pod.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: controllerKind, Name: "owner", Controller: &controller,
		}}
	}
	return pod
}

func budgetRefusal() error {
	return apierrors.NewTooManyRequests("the disruption budget does not allow it", 0)
}

func TestCordon_SetsUnschedulable(t *testing.T) {
	c := newCluster(t, newNode(false))
	// A second call for the same node is not an error.
	for range 2 {
		if err := Cordon(context.Background(), c, testNode); err != nil {
			t.Fatal(err)
		}
	}
	c.checkCordoned()
	for _, a := range c.Actions() {
		patch, ok := a.(kubetesting.PatchAction)
		if !ok {
			t.Errorf("a %s call was made, want patches only", a.GetVerb())
			continue
		}
		if got, want := string(patch.GetPatch()), `{"spec":{"unschedulable":true}}`; got != want {
			t.Errorf("patch: got %s, want %s", got, want)
		}
	}
	if err := Cordon(context.Background(), c, "absent"); !apierrors.IsNotFound(err) {
		t.Errorf("cordon of a node that does not exist: got %v, want not found", err)
	}
}

func TestDrain_EvictsThroughTheEvictionAPI(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		elsewhere := newPod("elsewhere", "ReplicaSet")
		elsewhere.Spec.NodeName = "worker-2"
		c := newCluster(t, newNode(true), newPod("api", "ReplicaSet"), newPod("db", "StatefulSet"), elsewhere)
		if err := Drain(context.Background(), c, testNode, time.Minute); err != nil {
			t.Fatal(err)
		}
		c.checkEvictions("shop/api", "shop/db")
		c.checkNoDelete()
	})
}

func TestDrain_BudgetRefusalRetriedThenDrainBlockedError(t *testing.T) {
	t.Run("retried", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newCluster(t, newNode(true), newPod("api", "ReplicaSet"))
			c.onEvict = func(pod *corev1.Pod) error {
				if len(c.evictions) < 3 {
					return budgetRefusal()
				}
				c.remove(pod)
				return nil
			}
			if err := Drain(context.Background(), c, testNode, time.Minute); err != nil {
				t.Fatal(err)
			}
			c.checkEvictions("shop/api", "shop/api", "shop/api")
			c.checkNoDelete()
		})
	})
	t.Run("blocked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newCluster(t, newNode(true), newPod("api", "ReplicaSet"), newPod("web", "ReplicaSet"))
			c.onEvict = func(pod *corev1.Pod) error {
				if pod.Name == "api" {
					return budgetRefusal()
				}
				c.remove(pod)
				return nil
			}
			start := time.Now()
			err := Drain(context.Background(), c, testNode, time.Minute)
			var blocked *DrainBlockedError
			if !errors.As(err, &blocked) {
				t.Fatalf("got %v, want a DrainBlockedError", err)
			}
			if blocked.Node != testNode || !slices.Equal(blocked.Pods, []string{"shop/api"}) {
				t.Errorf("got node %q and Pods %v, want %q and the Pod that is left", blocked.Node, blocked.Pods, testNode)
			}
			if took := time.Since(start); took != time.Minute {
				t.Errorf("the drain ended after %v, want its time limit", took)
			}
			if !slices.Contains(c.evictions, "shop/web") {
				t.Error("the Pod behind the refused one was not evicted")
			}
			c.checkCordoned()
			c.checkNoDelete()
		})
	})
}

func TestDrain_SkipsDaemonSetAndMirrorPods(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mirror := newPod("proxy", "")
		mirror.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: "hash"}
		c := newCluster(t, newNode(true), newPod("logs", "DaemonSet"), mirror, newPod("api", "ReplicaSet"))
		if err := Drain(context.Background(), c, testNode, time.Minute); err != nil {
			t.Fatal(err)
		}
		c.checkEvictions("shop/api")
		c.checkNoDelete()
	})
}

func TestDrain_UnmanagedPodRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// "api" sorts before "bare": it must not be evicted first.
		c := newCluster(t, newNode(true), newPod("api", "ReplicaSet"), newPod("bare", ""))
		err := Drain(context.Background(), c, testNode, time.Minute)
		var unmanaged *UnmanagedPodError
		if !errors.As(err, &unmanaged) {
			t.Fatalf("got %v, want an UnmanagedPodError", err)
		}
		if unmanaged.Node != testNode || !slices.Equal(unmanaged.Pods, []string{"shop/bare"}) {
			t.Errorf("got node %q and Pods %v", unmanaged.Node, unmanaged.Pods)
		}
		c.checkEvictions()
		c.checkNoDelete()
	})
}

func TestDrain_WaitsUntilPodsAreGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const grace = 31 * time.Second
		// Someone deleted the bare Pod already: it is waited for, not refused.
		bare := newPod("bare", "")
		c := newCluster(t, newNode(true), newPod("api", "ReplicaSet"), bare)
		c.terminate(bare, grace)
		c.onEvict = func(pod *corev1.Pod) error {
			c.terminate(pod, grace)
			return nil
		}
		start := time.Now()
		if err := Drain(context.Background(), c, testNode, time.Minute); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took < grace {
			t.Errorf("the drain ended after %v, before the Pods were gone", took)
		}
		c.checkEvictions("shop/api")
		c.checkNoDelete()
	})
}

func TestDrain_RefusesANodeThatIsNotCordoned(t *testing.T) {
	c := newCluster(t, newNode(false), newPod("api", "ReplicaSet"))
	if err := Drain(context.Background(), c, testNode, time.Minute); err == nil || !strings.Contains(err.Error(), "not cordoned") {
		t.Errorf("got %v, want a refusal", err)
	}
	if err := Drain(context.Background(), c, "absent", time.Minute); !apierrors.IsNotFound(err) {
		t.Errorf("drain of a node that does not exist: got %v, want not found", err)
	}
	c.checkEvictions()
}

func TestDrain_StopsAtAnEvictionThatFails(t *testing.T) {
	c := newCluster(t, newNode(true), newPod("api", "ReplicaSet"))
	c.onEvict = func(*corev1.Pod) error {
		return apierrors.NewInternalError(errors.New("two budgets select the Pod"))
	}
	err := Drain(context.Background(), c, testNode, time.Minute)
	if !apierrors.IsInternalError(err) || !strings.Contains(err.Error(), "shop/api") {
		t.Errorf("got %v, want the error of the API server with the Pod's name", err)
	}
	c.checkEvictions("shop/api")
}

// A Pod that went, or was replaced by one of the same name, between the list
// and its eviction does not stop the drain.
func TestDrain_GoesOnWhenThePodIsNoLongerTheOneListed(t *testing.T) {
	for name, refusal := range map[string]error{
		"gone":     apierrors.NewNotFound(podResource.GroupResource(), "api"),
		"replaced": apierrors.NewConflict(podResource.GroupResource(), "api", errors.New("the UID does not match")),
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newCluster(t, newNode(true), newPod("api", "ReplicaSet"), newPod("web", "ReplicaSet"))
				c.onEvict = func(pod *corev1.Pod) error {
					c.remove(pod)
					if pod.Name == "api" {
						return refusal
					}
					return nil
				}
				if err := Drain(context.Background(), c, testNode, time.Minute); err != nil {
					t.Fatal(err)
				}
				c.checkEvictions("shop/api", "shop/web")
			})
		})
	}
}

func TestReadFailuresEndTheCall(t *testing.T) {
	forbidden := func(resource string) kubetesting.ReactionFunc {
		return func(kubetesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(corev1.Resource(resource), "", errors.New("no such right"))
		}
	}
	c := newCluster(t, newNode(true), newPod("api", "ReplicaSet"))
	c.PrependReactor("list", "pods", forbidden("pods"))
	if err := Drain(context.Background(), c, testNode, time.Minute); !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), testNode) {
		t.Errorf("drain: got %v, want the refusal of the list with the node's name", err)
	}
	c.checkEvictions()
	c.PrependReactor("get", "nodes", forbidden("nodes"))
	if err := WaitReady(context.Background(), c, testNode, time.Minute); !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), testNode) {
		t.Errorf("wait-ready: got %v, want the refusal of the read with the node's name", err)
	}
}

func TestDrain_CancelIsNotADrainBlockedError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCluster(t, newNode(true), newPod("api", "ReplicaSet"))
		c.onEvict = func(*corev1.Pod) error { return budgetRefusal() }
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(10*time.Second, cancel)
		err := Drain(ctx, c, testNode, time.Minute)
		var blocked *DrainBlockedError
		if !errors.Is(err, context.Canceled) || errors.As(err, &blocked) {
			t.Errorf("got %v, want the cancellation", err)
		}
	})
}

func setReady(t *testing.T, c *cluster, status corev1.ConditionStatus) {
	node := newNode(false)
	node.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status, Reason: "KubeletState"}}
	err := c.Tracker().Update(nodeResource, node, "")
	if apierrors.IsNotFound(err) {
		err = c.Tracker().Add(node)
	}
	if err != nil {
		t.Error(err)
	}
}

func TestWaitReady_ReturnsWhenTheNodeHasJoinedAndIsReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCluster(t)
		time.AfterFunc(20*time.Second, func() { setReady(t, c, corev1.ConditionFalse) })
		time.AfterFunc(40*time.Second, func() { setReady(t, c, corev1.ConditionTrue) })
		start := time.Now()
		if err := WaitReady(context.Background(), c, testNode, time.Minute); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took < 40*time.Second {
			t.Errorf("returned after %v, before the node was Ready", took)
		}
	})
}

func TestWaitReady_TimesOut(t *testing.T) {
	for name, tc := range map[string]struct {
		status corev1.ConditionStatus
		want   string
	}{
		"not joined": {"", "has not joined"},
		"not ready":  {corev1.ConditionUnknown, "Ready is Unknown (KubeletState)"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newCluster(t)
				if tc.status != "" {
					setReady(t, c, tc.status)
				}
				start := time.Now()
				err := WaitReady(context.Background(), c, testNode, time.Minute)
				if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("got %v, want a time-out that says %q", err, tc.want)
				}
				if took := time.Since(start); took != time.Minute {
					t.Errorf("ended after %v, want the time limit", took)
				}
			})
		})
	}
}
