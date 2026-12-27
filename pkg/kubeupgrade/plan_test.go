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

package kubeupgrade

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
)

// clusterOf is a cluster in the state s: control nodes c0, c1, ... and
// workers w0, w1, ...
func clusterOf(s State) Cluster {
	var c Cluster
	for _, service := range []struct {
		name     string
		versions []Version
	}{
		{apiServer, s.APIServers},
		{controllerManager, s.ControllerManagers},
		{scheduler, s.Schedulers},
	} {
		for i, v := range service.versions {
			c.ControlPlane = append(c.ControlPlane, Instance{Service: service.name, Node: fmt.Sprintf("c%d", i), Version: v})
		}
	}
	for i, v := range s.Kubelets {
		c.Workers = append(c.Workers, Worker{Node: fmt.Sprintf("w%d", i), Image: "node-" + v.minorString(), Version: v})
	}
	return c
}

// build returns the steps to the target as "kind" or "kind node".
func build(t *testing.T, c Cluster, to string) []string {
	t.Helper()
	target := vs(t, to)[0]
	steps, err := Build(c, target, vs(t, supportedMinors))
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	var out []string
	for _, s := range steps {
		if s.Version != target {
			t.Errorf("step %+v is not to %v", s, target)
		}
		text := string(s.Kind)
		if s.Node != "" {
			text += " " + s.Node
		}
		out = append(out, text)
	}
	return out
}

func wantSteps(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("steps\n got %q\nwant %q", got, want)
	}
}

func TestBuild_APIServersBeforeControllersBeforeWorkers(t *testing.T) {
	// The order is that of the upgrade, not that of the record.
	c := clusterOf(state(t, "1.36 1.36 1.36", "1.36 1.36 1.36", "1.36 1.36 1.36", "1.36"))
	slices.Reverse(c.ControlPlane)
	wantSteps(t, build(t, c, "1.37"),
		"release-apiserver", "release-controllers",
		"cordon w0", "drain w0", "remove w0", "create w0", "wait-ready w0")
}

func TestBuild_OneWorkerAtATime(t *testing.T) {
	// Workers may be of different minors: each is replaced once.
	c := clusterOf(state(t, "1.37", "1.37", "1.37", "1.36 1.34 1.36"))
	wantSteps(t, build(t, c, "1.37"),
		"cordon w0", "drain w0", "remove w0", "create w0", "wait-ready w0",
		"cordon w1", "drain w1", "remove w1", "create w1", "wait-ready w1",
		"cordon w2", "drain w2", "remove w2", "create w2", "wait-ready w2")
}

func TestBuild_ResumeSkipsWhatIsAtTarget(t *testing.T) {
	replaceW0 := []string{"cordon w0", "drain w0", "remove w0", "create w0", "wait-ready w0"}
	for _, c := range []struct {
		name   string
		state  State
		target string
		want   []string
	}{
		{"some API servers done", state(t, "1.37 1.36 1.36", "1.36", "1.36", "1.36"), "1.37",
			append([]string{"release-apiserver", "release-controllers"}, replaceW0...)},
		{"API servers done", state(t, "1.37 1.37", "1.36 1.36", "1.36", "1.36"), "1.37",
			append([]string{"release-controllers"}, replaceW0...)},
		{"scheduler left", state(t, "1.37", "1.37", "1.36", "1.36"), "1.37",
			append([]string{"release-controllers"}, replaceW0...)},
		{"control plane done", state(t, "1.37", "1.37", "1.37", "1.36"), "1.37", replaceW0},
		// The new worker may not be Ready yet, so it is waited for before
		// another one is taken out, wherever it is in the record.
		{"one worker done", state(t, "1.37", "1.37", "1.37", "1.36 1.37"), "1.37",
			append([]string{"wait-ready w1"}, replaceW0...)},
		{"last worker not yet Ready", state(t, "1.37", "1.37", "1.37", "1.37"), "1.37", []string{"wait-ready w0"}},
		{"no workers", state(t, "1.37", "1.37", "1.37", ""), "1.37", nil},
		{"newer patch is not moved back", state(t, "1.37.2", "1.37.2", "1.37.2", ""), "1.37", nil},
		{"older patch is moved", state(t, "1.37.1", "1.37.1", "1.37.2", "1.37.1"), "1.37.2",
			append([]string{"release-apiserver", "release-controllers"}, replaceW0...)},
	} {
		t.Run(c.name, func(t *testing.T) {
			wantSteps(t, build(t, clusterOf(c.state), c.target), c.want...)
		})
	}
}

func TestBuild_RefusedUpgradeHasNoSteps(t *testing.T) {
	supported := vs(t, supportedMinors)
	steps, err := Build(clusterOf(uniform(t, "1.35")), Version{1, 37, 0}, supported)
	wantRefused(t, err, oneMinorAtATime, target, "1.37")
	if steps != nil {
		t.Errorf("a refused upgrade has the steps %v", steps)
	}

	// The version of a service that is not known would escape every rule.
	c := clusterOf(uniform(t, "1.36"))
	c.ControlPlane[1].Service = "kube-api-server"
	steps, err = Build(c, Version{1, 37, 0}, supported)
	const want = `kubeupgrade: "kube-api-server" on node "c1" is not a control-plane service`
	if err == nil || err.Error() != want {
		t.Errorf("error %v; want %s", err, want)
	}
	if steps != nil {
		t.Errorf("a refused upgrade has the steps %v", steps)
	}
}

// Every start state of two API servers, two controller managers, a scheduler
// and two workers at 1.33 to 1.38 that the rules admit for a move to 1.37.
// They include every state in which a release has moved one of two instances.
func TestBuild_EveryPrefixKeepsSkew(t *testing.T) {
	to := Version{1, 37, 0}
	supported := vs(t, supportedMinors)
	var minors []Version
	for minor := 33; minor <= 38; minor++ {
		minors = append(minors, Version{1, minor, 0})
	}
	var pairs [][]Version
	for _, a := range minors {
		for _, b := range minors {
			pairs = append(pairs, []Version{a, b})
		}
	}

	admitted := 0
	for _, apiServers := range pairs {
		for _, controllerManagers := range pairs {
			for _, sched := range minors {
				for _, kubelets := range pairs {
					start := State{apiServers, controllerManagers, []Version{sched}, kubelets}
					if CheckControlPlane(start, to, supported) != nil {
						continue
					}
					admitted++
					checkEveryPrefix(t, start, to, supported)
					if t.Failed() {
						return
					}
				}
			}
		}
	}
	if admitted == 0 {
		t.Fatal("the rules admit no start state")
	}
}

func checkEveryPrefix(t *testing.T, start State, to Version, supported []Version) {
	t.Helper()
	c := clusterOf(start)
	steps, err := Build(c, to, supported)
	if err != nil {
		t.Fatalf("from %v: Build: %v", start, err)
	}
	for i, step := range steps {
		// A new node meets the API servers that run when it is created. Before
		// they have all moved, the rules rightly refuse it.
		if step.Kind == Cordon || step.Kind == Create {
			if err := CheckNodes(c.State(), to, supported); err != nil {
				t.Fatalf("from %v: before step %d, %v: %v", start, i, step, err)
			}
		}
		before := clusterOf(c.State())
		next := Apply(c, step)
		if !reflect.DeepEqual(clusterOf(c.State()), before) {
			t.Fatalf("from %v: Apply of step %d, %v, changed its argument", start, i, step)
		}
		c = next
		if err := CheckControlPlane(c.State(), to, supported); err != nil {
			t.Fatalf("from %v: after step %d, %v: %v", start, i, step, err)
		}
	}
	end := c.State()
	for _, have := range [][]Version{end.APIServers, end.ControllerManagers, end.Schedulers, end.Kubelets} {
		if slices.ContainsFunc(have, func(v Version) bool { return v != to }) {
			t.Fatalf("from %v: the steps end at %v", start, end)
		}
	}
	if len(end.Kubelets) != len(start.Kubelets) {
		t.Fatalf("from %v: %d workers are left", start, len(end.Kubelets))
	}
}
