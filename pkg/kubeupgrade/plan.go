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
	"slices"
)

// Instance is one control-plane service on one control node.
type Instance struct {
	// Service is kube-apiserver, kube-controller-manager or kube-scheduler.
	Service string
	Node    string
	Version Version
}

// Worker is one kubelet node, at the version of its node image.
type Worker struct {
	Node    string
	Image   string
	Version Version
}

// Cluster is what the platform has on record of a tenant cluster.
type Cluster struct {
	ControlPlane []Instance
	Workers      []Worker
}

// State is the versions the skew rules compare.
func (c Cluster) State() State {
	var s State
	for _, i := range c.ControlPlane {
		switch i.Service {
		case apiServer:
			s.APIServers = append(s.APIServers, i.Version)
		case controllerManager:
			s.ControllerManagers = append(s.ControllerManagers, i.Version)
		case scheduler:
			s.Schedulers = append(s.Schedulers, i.Version)
		}
	}
	for _, w := range c.Workers {
		s.Kubelets = append(s.Kubelets, w.Version)
	}
	return s
}

// StepKind is what a Step does.
type StepKind string

const (
	// ReleaseAPIServer moves every kube-apiserver instance.
	ReleaseAPIServer StepKind = "release-apiserver"
	// ReleaseControllers moves every kube-controller-manager and
	// kube-scheduler instance.
	ReleaseControllers StepKind = "release-controllers"
	// Cordon, Drain and Remove take one worker out of the cluster.
	Cordon StepKind = "cordon"
	Drain  StepKind = "drain"
	Remove StepKind = "remove"
	// Create adds the worker that replaces the removed one.
	Create StepKind = "create"
	// WaitReady waits until a worker has joined and is Ready.
	WaitReady StepKind = "wait-ready"
)

// Step is one step of an upgrade.
type Step struct {
	Kind StepKind
	// Node is the worker the step is for, empty for a release. A new worker
	// has no name until it is created, so Create and the WaitReady after it
	// carry the name of the worker it replaces.
	Node string
	// Version is the target of the upgrade.
	Version Version
}

// Build returns the steps that move the cluster to the version to, in order:
// the API servers, the controllers, then the workers one at a time. What is
// already at the target is not moved again, so the steps for a cluster whose
// upgrade stopped are those that finish it. An upgrade CheckControlPlane
// refuses has no steps.
//
// A worker that was removed and not yet replaced is not in c, so Build cannot
// plan its replacement.
func Build(c Cluster, to Version, supported []Version) ([]Step, error) {
	for _, i := range c.ControlPlane {
		if !isAPIServer(i) && !isController(i) {
			return nil, fmt.Errorf("kubeupgrade: %q on node %q is not a control-plane service", i.Service, i.Node)
		}
	}
	if err := CheckControlPlane(c.State(), to, supported); err != nil {
		return nil, err
	}

	var steps []Step
	for _, release := range []struct {
		kind   StepKind
		covers func(Instance) bool
	}{
		{ReleaseAPIServer, isAPIServer},
		{ReleaseControllers, isController},
	} {
		if slices.ContainsFunc(c.ControlPlane, func(i Instance) bool { return release.covers(i) && i.Version.Less(to) }) {
			steps = append(steps, Step{Kind: release.kind, Version: to})
		}
	}

	// The record does not say whether a worker at the target is Ready. An
	// earlier run may have stopped waiting for it, so wait before another
	// worker is taken out.
	var replace []Step
	for _, w := range c.Workers {
		if !w.Version.Less(to) {
			steps = append(steps, Step{Kind: WaitReady, Node: w.Node, Version: to})
			continue
		}
		for _, kind := range []StepKind{Cordon, Drain, Remove, Create, WaitReady} {
			replace = append(replace, Step{Kind: kind, Node: w.Node, Version: to})
		}
	}
	return append(steps, replace...), nil
}

// Apply returns the cluster as it is on record once the step is done. It does
// not change c. The worker a Create adds has the name of the one it replaces
// and no image: both are known only when it is really created.
func Apply(c Cluster, step Step) Cluster {
	c.ControlPlane = slices.Clone(c.ControlPlane)
	c.Workers = slices.Clone(c.Workers)
	switch step.Kind {
	case ReleaseAPIServer:
		release(c.ControlPlane, isAPIServer, step.Version)
	case ReleaseControllers:
		release(c.ControlPlane, isController, step.Version)
	case Remove:
		c.Workers = slices.DeleteFunc(c.Workers, func(w Worker) bool { return w.Node == step.Node })
	case Create:
		c.Workers = append(c.Workers, Worker{Node: step.Node, Version: step.Version})
	case Cordon, Drain, WaitReady:
		// These change nothing that is on record.
	}
	return c
}

// release moves the covered instances that are older than to.
func release(instances []Instance, covers func(Instance) bool, to Version) {
	for i := range instances {
		if covers(instances[i]) && instances[i].Version.Less(to) {
			instances[i].Version = to
		}
	}
}

func isAPIServer(i Instance) bool { return i.Service == apiServer }

func isController(i Instance) bool {
	return i.Service == controllerManager || i.Service == scheduler
}
