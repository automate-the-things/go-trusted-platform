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

package opa

import "regexp"

// maxPolicyNameLength is the maximum allowed policy name length.
const maxPolicyNameLength = 256

// policyNameRegex validates policy names.
var policyNameRegex = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]*$`)

// ValidatePolicyName reports whether name is one LoadPolicy accepts: a letter
// followed by letters, digits, underscores or hyphens, at most 256 bytes. It
// is built with and without the opa tag, so a store can refuse a name before
// it holds the module.
func ValidatePolicyName(name string) error {
	if name == "" {
		return ErrInvalidPolicyName{Name: name, Reason: "name cannot be empty"}
	}

	if len(name) > maxPolicyNameLength {
		return ErrInvalidPolicyName{Name: name, Reason: "name exceeds maximum length"}
	}

	if !policyNameRegex.MatchString(name) {
		return ErrInvalidPolicyName{Name: name, Reason: "name must start with a letter and contain only alphanumeric characters, underscores, and hyphens"}
	}

	return nil
}
