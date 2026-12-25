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
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The components a rule limits, as SkewError names them.
const (
	target            = "upgrade target"
	apiServer         = "kube-apiserver"
	controllerManager = "kube-controller-manager"
	scheduler         = "kube-scheduler"
	kubelet           = "kubelet"
)

// Unlimited is a Rule bound that sets no limit.
const Unlimited = -1

// Rule limits how many minors a component may be from each version it is
// compared with. Patches are never compared.
type Rule struct {
	// Name identifies the rule in errors and in the documentation.
	Name string
	// Component is what the rule limits.
	Component string
	// Reference is what the component is compared with.
	Reference string
	// Newer and Older are the most minors the component may be newer or older
	// than the reference, or Unlimited.
	Newer, Older int
}

const (
	runningAPIServers      = "every running " + apiServer
	runningAndTargetServer = runningAPIServers + " and the " + target
)

var (
	supportedMinor  = Rule{Name: "supported-minor", Component: target, Reference: "one of the supported minors"}
	apiServerSkew   = Rule{Name: "apiserver-skew", Component: apiServer, Reference: runningAPIServers, Newer: 1, Older: 1}
	noDowngrade     = Rule{Name: "no-downgrade", Component: target, Reference: runningAPIServers, Newer: Unlimited}
	oneMinorAtATime = Rule{Name: "one-minor-at-a-time", Component: target, Reference: runningAPIServers, Newer: 1, Older: Unlimited}
	controllerSkew  = Rule{Name: "controller-skew", Component: controllerManager + ", " + scheduler, Reference: runningAndTargetServer, Older: 1}
	kubeletSkew     = Rule{Name: "kubelet-skew", Component: kubelet, Reference: runningAndTargetServer, Older: 3}
)

// Rules is the upstream version-skew policy, in the order it is checked.
var Rules = []Rule{supportedMinor, apiServerSkew, noDowngrade, oneMinorAtATime, controllerSkew, kubeletSkew}

// State is the version of each instance of a cluster's components.
type State struct {
	APIServers         []Version
	ControllerManagers []Version
	Schedulers         []Version
	Kubelets           []Version
}

// ErrSkew is the error every SkewError wraps.
var ErrSkew = errors.New("kubeupgrade: version skew refused")

// errNoAPIServer refuses a state in which no rule can be decided.
var errNoAPIServer = errors.New("kubeupgrade: the cluster has no recorded " + apiServer)

// SkewError is an upgrade the version-skew policy refuses.
type SkewError struct {
	// Rule is the rule the upgrade breaks.
	Rule Rule
	// Component is the component that breaks it, at the version Have.
	Component string
	Have      Version
	// Want says which minors the rule allows.
	Want string
}

func (e *SkewError) Error() string {
	return fmt.Sprintf("%v by rule %s: %s is %v, want %s", ErrSkew, e.Rule.Name, e.Component, e.Have, e.Want)
}

// Unwrap makes every SkewError ErrSkew.
func (e *SkewError) Unwrap() error { return ErrSkew }

// CheckControlPlane reports whether the control plane in the state s may move
// to the minor of to, or finish a move to it. supported is the minors that may
// be run. A refusal is a *SkewError.
func CheckControlPlane(s State, to Version, supported []Version) error {
	if err := checkSupported(to, supported); err != nil {
		return err
	}
	if len(s.APIServers) == 0 {
		return errNoAPIServer
	}
	// The other components meet the running API servers now and the target's
	// once the upgrade has begun.
	servers := append(slices.Clone(s.APIServers), to)
	for _, c := range []struct {
		rule       Rule
		component  string
		have       []Version
		references []Version
	}{
		{apiServerSkew, apiServer, s.APIServers, s.APIServers},
		{noDowngrade, target, []Version{to}, s.APIServers},
		{oneMinorAtATime, target, []Version{to}, s.APIServers},
		{controllerSkew, controllerManager, s.ControllerManagers, servers},
		{controllerSkew, scheduler, s.Schedulers, servers},
		{kubeletSkew, kubelet, s.Kubelets, servers},
	} {
		if err := c.rule.check(c.component, c.have, c.references); err != nil {
			return err
		}
	}
	return nil
}

// CheckNodes reports whether a worker of the cluster in the state s may be
// replaced by a node of the minor of to. The minor of the worker it replaces
// does not matter: the new node starts new. A refusal is a *SkewError.
func CheckNodes(s State, to Version, supported []Version) error {
	if err := checkSupported(to, supported); err != nil {
		return err
	}
	if len(s.APIServers) == 0 {
		return errNoAPIServer
	}
	return kubeletSkew.check(kubelet, []Version{to}, s.APIServers)
}

func checkSupported(to Version, supported []Version) error {
	minors := make([]string, 0, len(supported))
	for _, v := range supported {
		if v.MinorOf() == to.MinorOf() {
			return nil
		}
		minors = append(minors, v.minorString())
	}
	want := "a supported minor (there is none)"
	if len(minors) > 0 {
		want = "one of " + strings.Join(minors, ", ")
	}
	return &SkewError{Rule: supportedMinor, Component: target, Have: to, Want: want}
}

// check refuses the first of have that is further from one of the references
// than the rule allows. There is at least one reference. A version of another
// major is always too far.
func (r Rule) check(component string, have, references []Version) error {
	// Within reach of the oldest and the newest is within reach of them all.
	newestAllowed := slices.MinFunc(references, Version.compare).MinorOf()
	newestAllowed.Minor += r.Newer
	oldestAllowed := slices.MaxFunc(references, Version.compare).MinorOf()
	oldestAllowed.Minor = max(0, oldestAllowed.Minor-r.Older)
	for _, v := range have {
		want := ""
		switch {
		case r.Newer != Unlimited && newestAllowed.Less(v.MinorOf()):
			want = newestAllowed.minorString() + " or older"
		case r.Older != Unlimited && v.MinorOf().Less(oldestAllowed):
			want = oldestAllowed.minorString() + " or newer"
		default:
			continue
		}
		return &SkewError{Rule: r, Component: component, Have: v, Want: want}
	}
	return nil
}
