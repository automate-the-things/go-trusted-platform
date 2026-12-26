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

import "fmt"

// TooFewControlNodesError refuses a cluster of a tenant that has fewer control
// nodes than a control plane needs. CheckControlNodes returns it.
type TooFewControlNodesError struct {
	Tenant string
	Have   int
	Need   int
}

func (e *TooFewControlNodesError) Error() string {
	return fmt.Sprintf("tenant %q has %d control nodes; a Kubernetes cluster needs at least %d",
		e.Tenant, e.Have, e.Need)
}

// InvalidSpecError names the field of a Spec that is not valid, and why.
type InvalidSpecError struct {
	Field  string
	Reason string
}

func (e *InvalidSpecError) Error() string {
	return fmt.Sprintf("invalid Kubernetes cluster spec: %s: %s", e.Field, e.Reason)
}
