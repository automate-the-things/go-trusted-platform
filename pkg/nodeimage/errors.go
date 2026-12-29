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

package nodeimage

import (
	"errors"
	"fmt"
)

// ErrNotBuilt is returned by a binary built without the `kubernetes` tag.
var ErrNotBuilt = errors.New("the Kubernetes node image is not built into this binary: " +
	"it sits behind the `kubernetes` build tag; rebuild with -tags kubernetes " +
	"(make build WITH_KUBERNETES=1)")

// MinorError is returned for a Kubernetes minor that cannot be parsed or has
// no recipe.
type MinorError struct {
	// Value is the minor as it was given.
	Value string
	// Reason says why it is refused.
	Reason string
}

func (e *MinorError) Error() string {
	return fmt.Sprintf("Kubernetes minor %q: %s", e.Value, e.Reason)
}

// RecipeError is returned when the recipe table breaks its rule.
type RecipeError struct {
	// Minor is the minor of the refused recipe, 0 when the table as a whole
	// is refused.
	Minor Minor
	// Reason says which part of the rule is broken.
	Reason string
}

func (e *RecipeError) Error() string {
	if e.Minor == 0 {
		return "node image recipes: " + e.Reason
	}
	return fmt.Sprintf("node image recipe %s: %s", e.Minor, e.Reason)
}

// EndpointError is returned for a container runtime endpoint the kubelet must
// not be given.
type EndpointError struct {
	// Endpoint is the endpoint as it was given.
	Endpoint string
	// Reason says why it is refused.
	Reason string
}

func (e *EndpointError) Error() string {
	return fmt.Sprintf("container runtime endpoint %q: %s", e.Endpoint, e.Reason)
}

// ParamError is returned for a kubelet parameter that is empty or that the
// kubelet must not be given.
type ParamError struct {
	// Field is the field of KubeletParams.
	Field string
	// Reason says why it is refused.
	Reason string
}

func (e *ParamError) Error() string {
	return "kubelet parameter " + e.Field + " " + e.Reason
}
