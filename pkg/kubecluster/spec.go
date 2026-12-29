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

package kubecluster

import (
	"regexp"
	"strings"
)

// MinControlNodes is the fewest control nodes a tenant's cluster runs on: the
// smallest set that keeps a quorum when one node is lost.
const MinControlNodes = 3

var (
	// dnsLabel is an RFC 1123 label: at most 63 characters.
	dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

	// kubernetesMinor is a release line, "<major>.<minor>", without a patch.
	kubernetesMinor = regexp.MustCompile(`^[1-9][0-9]*\.(0|[1-9][0-9]*)$`)
)

// Spec is the cluster a tenant asks for.
type Spec struct {
	// Name is the cluster's name, a DNS label.
	Name string
	// Tenant is the tenant whose control nodes carry the control plane.
	Tenant string
	// KubernetesMinor is the Kubernetes release line, for example "1.36".
	KubernetesMinor string
	// Workers is the number of worker nodes; zero is valid.
	Workers int
}

// Validate returns an *InvalidSpecError for the first field that is not valid.
// It checks the form of the fields only: whether the platform supports the
// release line, and whether the tenant exists and has the control nodes, is
// not known here.
func (s Spec) Validate() error {
	if !dnsLabel.MatchString(s.Name) {
		return &InvalidSpecError{Field: "Name", Reason: "must be a DNS label: 1 to 63 lower-case letters, " +
			"digits or hyphens, starting and ending with a letter or digit"}
	}
	if strings.TrimSpace(s.Tenant) == "" {
		return &InvalidSpecError{Field: "Tenant", Reason: "must not be empty"}
	}
	if !kubernetesMinor.MatchString(s.KubernetesMinor) {
		return &InvalidSpecError{Field: "KubernetesMinor", Reason: `must be <major>.<minor>, for example "1.36"`}
	}
	if s.Workers < 0 {
		return &InvalidSpecError{Field: "Workers", Reason: "must not be negative"}
	}
	return nil
}

// Phase is the step of its life a cluster is in.
type Phase string

// The phases of a cluster.
const (
	PhaseCreating Phase = "creating"
	PhaseReady    Phase = "ready"
	PhaseScaling  Phase = "scaling"
	PhaseDeleting Phase = "deleting"
	PhaseFailed   Phase = "failed"
)

// Status is what the platform reports of a cluster.
type Status struct {
	Phase Phase
	// ControlNodes is the number of nodes that carry the control plane.
	ControlNodes int
	// WorkersReady is the number of workers whose node is Ready.
	WorkersReady int
	// Reason says why the cluster is in its phase, when there is more to say.
	Reason string
}

// CheckControlNodes returns a *TooFewControlNodesError when the tenant has
// fewer than MinControlNodes control nodes. It is the only place that refuses
// a cluster for its number of control nodes.
func CheckControlNodes(tenant string, have int) error {
	if have < MinControlNodes {
		return &TooFewControlNodesError{Tenant: tenant, Have: have, Need: MinControlNodes}
	}
	return nil
}
