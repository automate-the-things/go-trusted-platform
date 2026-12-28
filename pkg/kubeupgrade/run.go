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
	"fmt"
	"slices"
)

// Release is the version some control-plane services move to.
type Release struct {
	Services []string
	Version  Version
}

// ControlPlane is the control-plane services of one cluster.
type ControlPlane interface {
	// Apply rolls the release out and returns when it is complete.
	Apply(ctx context.Context, release Release) error
	// Instances is every instance on record.
	Instances(ctx context.Context) ([]Instance, error)
}

// Workers is the kubelet nodes of one cluster.
type Workers interface {
	// List is every worker on record. A worker is on record from Add to Remove,
	// whether it has joined or not.
	List(ctx context.Context) ([]Worker, error)
	// Add creates a worker from the node image and returns the worker's name.
	// It does not wait for the worker to join.
	Add(ctx context.Context, image string) (node string, err error)
	Remove(ctx context.Context, node string) error
}

// Image is a node image and the kubelet version it carries.
type Image struct {
	Name    string
	Version Version
}

// Images is the signed node images whose reference values are registered.
type Images interface {
	// ForMinor is the node image of the minor.
	ForMinor(ctx context.Context, minor Version) (Image, error)
	// Supported is every minor that has a node image.
	Supported(ctx context.Context) ([]Version, error)
}

// Kube is what an upgrade asks of the cluster's own API server. Each call may
// be repeated for a node it was already made for.
type Kube interface {
	Cordon(ctx context.Context, node string) error
	// Drain evicts the node's Pods and returns when they are gone. It fails at
	// its time limit and never deletes a Pod by force.
	Drain(ctx context.Context, node string) error
	// WaitReady returns when the node has joined and is Ready. It fails at its
	// time limit.
	WaitReady(ctx context.Context, node string) error
}

// StepError is an upgrade that stopped at a step. The steps before it are done
// and stay done.
type StepError struct {
	Step Step
	Err  error
}

func (e *StepError) Error() string {
	text := fmt.Sprintf("kubeupgrade: step %s to %v", e.Step.Kind, e.Step.Version)
	if e.Step.Node != "" {
		text += fmt.Sprintf(" of worker %q", e.Step.Node)
	}
	return fmt.Sprintf("%s: %v", text, e.Err)
}

func (e *StepError) Unwrap() error { return e.Err }

// Runner upgrades one cluster. Two runs for the same cluster must not overlap.
type Runner struct {
	ControlPlane ControlPlane
	Workers      Workers
	Images       Images
	Kube         Kube
}

// Run moves the cluster to the version to, or finishes a move to it that
// stopped. An upgrade that is refused changes nothing. Once it has begun, the
// first step that fails, that the skew rules refuse or that finds ctx cancelled
// stops it with a *StepError. Nothing is rolled back: Run again resumes.
//
// A run that stops at a Create leaves the cluster one worker short. The removed
// worker is no longer on record, so no later run replaces it.
func (r *Runner) Run(ctx context.Context, to Version) error {
	supported, err := r.Images.Supported(ctx)
	if err != nil {
		return fmt.Errorf("kubeupgrade: read the supported minors: %w", err)
	}
	cluster, err := r.read(ctx)
	if err != nil {
		return fmt.Errorf("kubeupgrade: %w", err)
	}
	steps, err := Build(cluster, to, supported)
	if err != nil {
		return err
	}
	image, err := r.Images.ForMinor(ctx, to.MinorOf())
	if err != nil {
		return fmt.Errorf("kubeupgrade: find the node image of %s: %w", to.minorString(), err)
	}
	// A worker of an older patch would be replaced again by every run.
	if image.Version.MinorOf() != to.MinorOf() || image.Version.Less(to) {
		return fmt.Errorf("kubeupgrade: node image %q is of %v, which does not bring a worker to %v", image.Name, image.Version, to)
	}

	// replacements has the name of each new worker by that of the one it
	// replaces, which is the name its steps carry.
	replacements := map[string]string{}
	for _, step := range steps {
		err := r.recheck(ctx, step, supported)
		if err != nil {
			err = fmt.Errorf("not begun: %w", err)
		} else {
			err = r.do(ctx, step, image, replacements)
		}
		if err != nil {
			if step.Kind == Create {
				err = fmt.Errorf("the worker was removed and has no replacement: %w", err)
			}
			return &StepError{Step: step, Err: err}
		}
	}
	return nil
}

// recheck reports whether the step may begin, on the state as it is now: the
// cluster may have changed since the steps were built.
func (r *Runner) recheck(ctx context.Context, step Step, supported []Version) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cluster, err := r.read(ctx)
	if err != nil {
		return err
	}
	// The state the step leads to must be admitted too: controllers may not
	// move while an API server is behind.
	for _, c := range []Cluster{cluster, Apply(cluster, step)} {
		if err := CheckControlPlane(c.State(), step.Version, supported); err != nil {
			return err
		}
	}
	if step.Kind == Cordon || step.Kind == Create {
		return CheckNodes(cluster.State(), step.Version, supported)
	}
	return nil
}

func (r *Runner) do(ctx context.Context, step Step, image Image, replacements map[string]string) error {
	switch step.Kind {
	case ReleaseAPIServer:
		return r.release(ctx, Release{Services: []string{apiServer}, Version: step.Version})
	case ReleaseControllers:
		return r.release(ctx, Release{Services: []string{controllerManager, scheduler}, Version: step.Version})
	case Cordon:
		return r.Kube.Cordon(ctx, step.Node)
	case Drain:
		return r.Kube.Drain(ctx, step.Node)
	case Remove:
		return r.Workers.Remove(ctx, step.Node)
	case Create:
		node, err := r.Workers.Add(ctx, image.Name)
		if err != nil {
			return err
		}
		replacements[step.Node] = node
		return nil
	case WaitReady:
		node, replaced := replacements[step.Node]
		if !replaced {
			return r.Kube.WaitReady(ctx, step.Node)
		}
		if err := r.Kube.WaitReady(ctx, node); err != nil {
			return fmt.Errorf("its replacement %q: %w", node, err)
		}
		return nil
	default:
		return fmt.Errorf("unknown step %q", step.Kind)
	}
}

// release applies the release and checks on record that it left no instance
// behind.
func (r *Runner) release(ctx context.Context, release Release) error {
	if err := r.ControlPlane.Apply(ctx, release); err != nil {
		return err
	}
	instances, err := r.ControlPlane.Instances(ctx)
	if err != nil {
		return fmt.Errorf("read the control plane: %w", err)
	}
	for _, i := range instances {
		if slices.Contains(release.Services, i.Service) && i.Version.Less(release.Version) {
			return fmt.Errorf("%s on node %q is still at %v", i.Service, i.Node, i.Version)
		}
	}
	return nil
}

func (r *Runner) read(ctx context.Context) (Cluster, error) {
	instances, err := r.ControlPlane.Instances(ctx)
	if err != nil {
		return Cluster{}, fmt.Errorf("read the control plane: %w", err)
	}
	workers, err := r.Workers.List(ctx)
	if err != nil {
		return Cluster{}, fmt.Errorf("read the workers: %w", err)
	}
	return Cluster{ControlPlane: instances, Workers: workers}, nil
}
