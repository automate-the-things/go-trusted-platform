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

package secrets

import (
	"testing"
)

// TestCov964_ErrFileReadFailedWithoutCause asserts the message and nil
// Unwrap of a read failure that carries no cause.
func TestCov964_ErrFileReadFailedWithoutCause(t *testing.T) {
	err := ErrFileReadFailed{Path: "/secret"}
	if got, want := err.Error(), `secrets: failed to read file secret "/secret"`; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if err.Unwrap() != nil {
		t.Errorf("Unwrap() = %v, want nil", err.Unwrap())
	}
}
