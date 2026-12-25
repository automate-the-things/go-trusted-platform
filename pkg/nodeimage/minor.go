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
	"strconv"
	"strings"
)

// Minor is a minor release of Kubernetes 1: Minor(36) is 1.36.
type Minor uint16

// OldestMinor is the oldest minor a node image may have.
const OldestMinor Minor = 36

// String returns the minor as upstream writes it, such as "1.36".
func (m Minor) String() string {
	return "1." + strconv.FormatUint(uint64(m), 10)
}

// ParseMinor parses a minor written as "1.36". Any other form, a patch
// release or a leading "v" among them, is a MinorError.
func ParseMinor(s string) (Minor, error) {
	n, err := strconv.ParseUint(strings.TrimPrefix(s, "1."), 10, 16)
	// The text must be the one String gives, which refuses a missing "1.",
	// a leading zero and every other spelling.
	if m := Minor(n); err == nil && m.String() == s {
		return m, nil
	}
	return 0, &MinorError{Value: s, Reason: `not of the form "1.36"`}
}
