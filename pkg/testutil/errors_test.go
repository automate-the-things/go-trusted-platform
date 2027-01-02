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

package testutil

import (
	"errors"
	"fmt"
	"testing"
)

func TestCov964_ErrNotTLSConnection(t *testing.T) {
	err := fmt.Errorf("accept: %w", ErrNotTLSConnection)

	if got, want := ErrNotTLSConnection.Error(), "testutil: accepted connection is not a TLS connection"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
	if !errors.Is(err, ErrNotTLSConnection) {
		t.Fatalf("errors.Is(%v, ErrNotTLSConnection) = false, want true", err)
	}
	var typed ErrNotTLSConnectionType
	if !errors.As(err, &typed) {
		t.Fatalf("errors.As(%v, *ErrNotTLSConnectionType) = false, want true", err)
	}
}
