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
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// memory is every seam of a Runner over a cluster held in memory. A new worker
// is named n1, n2, ...
type memory struct {
	cluster   Cluster
	supported []Version
	image     Image
	imageErr  error

	// calls are the changes and waits asked for, in order.
	calls []string
	// fail is the error of a call.
	fail map[string]error
	// during runs in a call, before it changes anything.
	during map[string]func()
	// onRead runs before the nth read of the control plane, from 1.
	onRead   map[int]func()
	reads    int
	added    int
	cordoned []string
}

func newMemory(t *testing.T, s State) *memory {
	t.Helper()
	return &memory{
		cluster:   clusterOf(s),
		supported: vs(t, supportedMinors),
		image:     Image{Name: "node-1.37", Version: Version{1, 37, 0}},
		fail:      map[string]error{},
		during:    map[string]func(){},
		onRead:    map[int]func(){},
	}
}

func (m *memory) runner() *Runner {
	return &Runner{ControlPlane: m, Workers: m, Images: m, Kube: m}
}

func (m *memory) call(parts ...string) error {
	text := strings.Join(parts, " ")
	m.calls = append(m.calls, text)
	if hook := m.during[text]; hook != nil {
		hook()
	}
	return m.fail[text]
}

func (m *memory) Apply(_ context.Context, r Release) error {
	if err := m.call("apply", strings.Join(r.Services, "+"), r.Version.minorString()); err != nil {
		return err
	}
	release(m.cluster.ControlPlane, func(i Instance) bool { return slices.Contains(r.Services, i.Service) }, r.Version)
	return nil
}

func (m *memory) Instances(context.Context) ([]Instance, error) {
	m.reads++
	if hook := m.onRead[m.reads]; hook != nil {
		hook()
	}
	return slices.Clone(m.cluster.ControlPlane), m.fail["instances"]
}

func (m *memory) List(context.Context) ([]Worker, error) {
	return slices.Clone(m.cluster.Workers), m.fail["list"]
}

func (m *memory) Add(_ context.Context, image string) (string, error) {
	if err := m.call("add", image); err != nil {
		return "", err
	}
	m.added++
	node := fmt.Sprintf("n%d", m.added)
	m.cluster.Workers = append(m.cluster.Workers, Worker{Node: node, Image: image, Version: m.image.Version})
	return node, nil
}

func (m *memory) Remove(_ context.Context, node string) error {
	if err := m.call("remove", node); err != nil {
		return err
	}
	m.cluster.Workers = slices.DeleteFunc(m.cluster.Workers, func(w Worker) bool { return w.Node == node })
	return nil
}

func (m *memory) ForMinor(_ context.Context, minor Version) (Image, error) {
	if minor != minor.MinorOf() {
		return Image{}, fmt.Errorf("%v is not a minor", minor)
	}
	return m.image, m.imageErr
}

func (m *memory) Supported(context.Context) ([]Version, error) {
	return m.supported, m.fail["supported"]
}

func (m *memory) Cordon(_ context.Context, node string) error {
	if err := m.call("cordon", node); err != nil {
		return err
	}
	m.cordoned = append(m.cordoned, node)
	return nil
}

func (m *memory) Drain(_ context.Context, node string) error { return m.call("drain", node) }

func (m *memory) WaitReady(_ context.Context, node string) error { return m.call("wait-ready", node) }

// setServices moves every instance of the services to the version v, up or down.
func (m *memory) setServices(v Version, services ...string) {
	for i := range m.cluster.ControlPlane {
		if slices.Contains(services, m.cluster.ControlPlane[i].Service) {
			m.cluster.ControlPlane[i].Version = v
		}
	}
}

// wantStopped fails unless err is a StepError of the step.
func wantStopped(t *testing.T, err error, kind StepKind, node string) {
	t.Helper()
	var stopped *StepError
	if !errors.As(err, &stopped) {
		t.Fatalf("error %v; want a *StepError", err)
	}
	if want := (Step{Kind: kind, Node: node, Version: Version{1, 37, 0}}); stopped.Step != want {
		t.Errorf("stopped at %+v; want %+v", stopped.Step, want)
	}
}

const (
	applyAPIServers  = "apply kube-apiserver 1.37"
	applyControllers = "apply kube-controller-manager+kube-scheduler 1.37"
)

var to137 = Version{1, 37, 0}

func TestRun_RechecksSkewBeforeEachStep(t *testing.T) {
	old, newer := Version{1, 36, 0}, Version{1, 38, 0}
	apiServersNewer := func(m *memory) { m.setServices(newer, apiServer) }
	controlPlaneOld := func(m *memory) { m.setServices(old, apiServer, controllerManager, scheduler) }
	workerSteps := []string{"cordon w0", "drain w0", "remove w0", "add node-1.37", "wait-ready n1"}

	// The upgrade reads the control plane once to plan it and once before each
	// step. A release is read once more, to see that it is complete.
	for _, c := range []struct {
		name      string
		start     State
		read      int
		change    func(*memory)
		kind      StepKind
		node      string
		rule      Rule
		component string
		have      string
		calls     []string
	}{
		{"release of the API servers", uniform(t, "1.36"), 2, apiServersNewer,
			ReleaseAPIServer, "", noDowngrade, target, "1.37", nil},
		// The release would bring this one to the target too, two minors at once.
		{"release over an API server two minors behind", uniform(t, "1.36"), 2,
			func(m *memory) { m.cluster.ControlPlane[0].Version = Version{1, 35, 0} },
			ReleaseAPIServer, "", oneMinorAtATime, target, "1.37", nil},
		{"release of the controllers", uniform(t, "1.36"), 4,
			func(m *memory) { m.cluster.ControlPlane[0].Version = old },
			ReleaseControllers, "", controllerSkew, controllerManager, "1.37", []string{applyAPIServers}},
		{"cordon", state(t, "1.37", "1.37", "1.37", "1.36"), 2, controlPlaneOld,
			Cordon, "w0", kubeletSkew, kubelet, "1.37", nil},
		{"drain", state(t, "1.37", "1.37", "1.37", "1.36"), 3, apiServersNewer,
			Drain, "w0", noDowngrade, target, "1.37", workerSteps[:1]},
		{"remove", state(t, "1.37", "1.37", "1.37", "1.36"), 4, apiServersNewer,
			Remove, "w0", noDowngrade, target, "1.37", workerSteps[:2]},
		{"create", state(t, "1.37", "1.37", "1.37", "1.36"), 5, controlPlaneOld,
			Create, "w0", kubeletSkew, kubelet, "1.37", workerSteps[:3]},
		{"wait", state(t, "1.37", "1.37", "1.37", "1.36"), 6, apiServersNewer,
			WaitReady, "w0", noDowngrade, target, "1.37", workerSteps[:4]},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newMemory(t, c.start)
			m.onRead[c.read] = func() { c.change(m) }
			err := m.runner().Run(t.Context(), to137)
			wantStopped(t, err, c.kind, c.node)
			wantRefused(t, err, c.rule, c.component, c.have)
			wantSteps(t, m.calls, c.calls...)
		})
	}
}

func TestRun_StopsAtFirstFailedStepAndNamesIt(t *testing.T) {
	broken := errors.New("broken")
	all := []string{applyAPIServers, applyControllers, "cordon w0", "drain w0", "remove w0", "add node-1.37", "wait-ready n1"}
	for i, c := range []struct {
		kind StepKind
		node string
		text string
	}{
		{ReleaseAPIServer, "", `kubeupgrade: step release-apiserver to 1.37.0: broken`},
		{ReleaseControllers, "", `kubeupgrade: step release-controllers to 1.37.0: broken`},
		{Cordon, "w0", `kubeupgrade: step cordon to 1.37.0 of worker "w0": broken`},
		{Drain, "w0", `kubeupgrade: step drain to 1.37.0 of worker "w0": broken`},
		{Remove, "w0", `kubeupgrade: step remove to 1.37.0 of worker "w0": broken`},
		{Create, "w0", `kubeupgrade: step create to 1.37.0 of worker "w0": the worker was removed and has no replacement: broken`},
		{WaitReady, "w0", `kubeupgrade: step wait-ready to 1.37.0 of worker "w0": its replacement "n1": broken`},
	} {
		t.Run(string(c.kind), func(t *testing.T) {
			m := newMemory(t, state(t, "1.36 1.36", "1.36", "1.36", "1.36 1.36"))
			m.fail[all[i]] = broken
			err := m.runner().Run(t.Context(), to137)
			wantStopped(t, err, c.kind, c.node)
			if !errors.Is(err, broken) || err.Error() != c.text {
				t.Errorf("error\n got %v\nwant %s", err, c.text)
			}
			wantSteps(t, m.calls, all[:i+1]...)
		})
	}

	t.Run("release that leaves an instance behind", func(t *testing.T) {
		m := newMemory(t, uniform(t, "1.36"))
		m.onRead[3] = func() { m.cluster.ControlPlane[1].Version = Version{1, 36, 0} }
		err := m.runner().Run(t.Context(), to137)
		wantStopped(t, err, ReleaseAPIServer, "")
		if want := `kube-apiserver on node "c1" is still at 1.36.0`; !strings.Contains(err.Error(), want) {
			t.Errorf("error %v; want it to say %s", err, want)
		}
		wantSteps(t, m.calls, applyAPIServers)
	})

	// A state that cannot be read cannot be checked, so the step is not begun.
	for _, read := range []string{"instances", "list"} {
		t.Run("state not read: "+read, func(t *testing.T) {
			m := newMemory(t, uniform(t, "1.36"))
			m.onRead[2] = func() { m.fail[read] = broken }
			err := m.runner().Run(t.Context(), to137)
			wantStopped(t, err, ReleaseAPIServer, "")
			if !errors.Is(err, broken) {
				t.Errorf("error %v; want it to wrap %v", err, broken)
			}
			wantSteps(t, m.calls)
		})
	}
}

func TestRun_ClusterNotReadRefusedBeforeAnyStep(t *testing.T) {
	broken := errors.New("broken")
	for _, c := range []struct{ read, text string }{
		{"instances", "kubeupgrade: read the control plane: broken"},
		{"list", "kubeupgrade: read the workers: broken"},
	} {
		t.Run(c.read, func(t *testing.T) {
			m := newMemory(t, uniform(t, "1.36"))
			m.fail[c.read] = broken
			err := m.runner().Run(t.Context(), to137)
			if !errors.Is(err, broken) || err.Error() != c.text {
				t.Errorf("error\n got %v\nwant %s", err, c.text)
			}
			wantSteps(t, m.calls)
		})
	}
}

// A release that cannot be seen to be complete is not reported as done.
func TestRun_ReleaseNotReadBackStops(t *testing.T) {
	broken := errors.New("broken")
	m := newMemory(t, uniform(t, "1.36"))
	m.onRead[3] = func() { m.fail["instances"] = broken }
	err := m.runner().Run(t.Context(), to137)
	wantStopped(t, err, ReleaseAPIServer, "")
	const want = "kubeupgrade: step release-apiserver to 1.37.0: read the control plane: broken"
	if !errors.Is(err, broken) || err.Error() != want {
		t.Errorf("error\n got %v\nwant %s", err, want)
	}
	wantSteps(t, m.calls, applyAPIServers)
}

func TestRunner_UnknownStepRefused(t *testing.T) {
	m := newMemory(t, uniform(t, "1.36"))
	err := m.runner().do(t.Context(), Step{Kind: "reboot", Node: "w0", Version: to137}, m.image, nil)
	if err == nil || err.Error() != `unknown step "reboot"` {
		t.Errorf("error %v; want the step refused as unknown", err)
	}
	wantSteps(t, m.calls)
}

func TestRun_DrainBlockedLeavesNodeCordonedAndStops(t *testing.T) {
	m := newMemory(t, state(t, "1.37", "1.37", "1.37", "1.36 1.36"))
	blocked := errors.New("a budget allows no eviction")
	m.fail["drain w0"] = blocked
	err := m.runner().Run(t.Context(), to137)
	wantStopped(t, err, Drain, "w0")
	if !errors.Is(err, blocked) {
		t.Errorf("error %v; want it to wrap %v", err, blocked)
	}
	wantSteps(t, m.calls, "cordon w0", "drain w0")
	if !slices.Equal(m.cordoned, []string{"w0"}) || len(m.cluster.Workers) != 2 {
		t.Errorf("cordoned %q of the workers %v; want w0 of w0 and w1", m.cordoned, m.cluster.Workers)
	}
}

func TestRun_ReplacementNotReadyStopsBeforeNextNode(t *testing.T) {
	m := newMemory(t, state(t, "1.37", "1.37", "1.37", "1.36 1.36"))
	m.fail["wait-ready n1"] = errors.New("not Ready")
	wantStopped(t, m.runner().Run(t.Context(), to137), WaitReady, "w0")
	wantSteps(t, m.calls, "cordon w0", "drain w0", "remove w0", "add node-1.37", "wait-ready n1")

	// The next run waits for it too before it takes w1 out.
	m.calls = nil
	wantStopped(t, m.runner().Run(t.Context(), to137), WaitReady, "n1")
	wantSteps(t, m.calls, "wait-ready n1")
}

func TestRun_NoImageForTargetRefusedBeforeAnyStep(t *testing.T) {
	missing := errors.New("no image")
	for _, c := range []struct {
		name   string
		change func(*memory)
		check  func(*testing.T, error)
	}{
		{"minor not supported", func(m *memory) { m.supported = vs(t, "1.35 1.36") }, func(t *testing.T, err error) {
			wantRefused(t, err, supportedMinor, target, "1.37.2")
		}},
		{"supported minors not read", func(m *memory) { m.fail["supported"] = missing }, nil},
		{"no image of the minor", func(m *memory) { m.imageErr = missing }, nil},
		{"image of an older patch", func(m *memory) { m.image.Version = Version{1, 37, 1} }, func(t *testing.T, err error) {
			const want = `kubeupgrade: node image "node-1.37" is of 1.37.1, which does not bring a worker to 1.37.2`
			if err == nil || err.Error() != want {
				t.Errorf("error %v; want %s", err, want)
			}
		}},
		{"image of another minor", func(m *memory) { m.image.Version = Version{1, 38, 0} }, func(t *testing.T, err error) {
			const want = `kubeupgrade: node image "node-1.37" is of 1.38.0, which does not bring a worker to 1.37.2`
			if err == nil || err.Error() != want {
				t.Errorf("error %v; want %s", err, want)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newMemory(t, uniform(t, "1.36"))
			m.image.Version = Version{1, 37, 2}
			c.change(m)
			err := m.runner().Run(t.Context(), Version{1, 37, 2})
			if c.check != nil {
				c.check(t, err)
			} else if !errors.Is(err, missing) {
				t.Errorf("error %v; want it to wrap %v", err, missing)
			}
			var stopped *StepError
			if errors.As(err, &stopped) {
				t.Errorf("error %v names a step, and none was begun", err)
			}
			wantSteps(t, m.calls)
		})
	}
}

func TestRun_SecondRunResumes(t *testing.T) {
	full := []string{
		applyAPIServers, applyControllers,
		"cordon w0", "drain w0", "remove w0", "add node-1.37", "wait-ready n1",
		"cordon w1", "drain w1", "remove w1", "add node-1.37", "wait-ready n2",
	}
	broken := errors.New("broken")
	for _, c := range []struct {
		fails  string
		second []string
		// workers are left at the end.
		workers int
	}{
		{applyAPIServers, full, 2},
		{applyControllers, full[1:], 2},
		{"cordon w0", full[2:], 2},
		{"drain w0", full[2:], 2},
		{"remove w0", full[2:], 2},
		// The removed worker is not on record, so nothing replaces it.
		{"add node-1.37", []string{"cordon w1", "drain w1", "remove w1", "add node-1.37", "wait-ready n1"}, 1},
		{"wait-ready n1", full[6:], 2},
		{"drain w1", append([]string{"wait-ready n1"}, full[7:]...), 2},
	} {
		t.Run(c.fails, func(t *testing.T) {
			m := newMemory(t, state(t, "1.36 1.36", "1.36", "1.36", "1.36 1.36"))
			m.fail[c.fails] = broken
			if err := m.runner().Run(t.Context(), to137); !errors.Is(err, broken) {
				t.Fatalf("first run: error %v; want it to wrap %v", err, broken)
			}
			delete(m.fail, c.fails)
			m.calls = nil
			if err := m.runner().Run(t.Context(), to137); err != nil {
				t.Fatalf("second run: %v", err)
			}
			wantSteps(t, m.calls, c.second...)
			for _, w := range m.cluster.Workers {
				if w.Version != to137 {
					t.Errorf("worker %+v is not at the target", w)
				}
			}
			if len(m.cluster.Workers) != c.workers {
				t.Errorf("%d workers are left; want %d", len(m.cluster.Workers), c.workers)
			}
		})
	}
}

func TestRun_CancelStopsBetweenSteps(t *testing.T) {
	for _, c := range []struct {
		during string
		kind   StepKind
		calls  []string
		text   string
	}{
		{"drain w0", Remove, []string{"cordon w0", "drain w0"},
			`kubeupgrade: step remove to 1.37.0 of worker "w0": not begun: context canceled`},
		{"remove w0", Create, []string{"cordon w0", "drain w0", "remove w0"},
			`kubeupgrade: step create to 1.37.0 of worker "w0": the worker was removed and has no replacement: not begun: context canceled`},
	} {
		t.Run(c.during, func(t *testing.T) {
			m := newMemory(t, state(t, "1.37", "1.37", "1.37", "1.36"))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			// The step that runs is finished; the one after it is not begun.
			m.during[c.during] = cancel
			err := m.runner().Run(ctx, to137)
			wantStopped(t, err, c.kind, "w0")
			if !errors.Is(err, context.Canceled) || err.Error() != c.text {
				t.Errorf("error\n got %v\nwant %s", err, c.text)
			}
			wantSteps(t, m.calls, c.calls...)
		})
	}
}
