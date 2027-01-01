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

package main

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// TestRetryOperation_RefusesNoAttempts checks that a number of attempts
// below 1 is an error, never a success of an operation that did not run.
func TestRetryOperation_RefusesNoAttempts(t *testing.T) {
	calls := 0
	op := func(context.Context) error { calls++; return nil }
	for _, n := range []int{0, -1} {
		if err := retryOperation(context.Background(), logging.DefaultLogger(), n, 0, op); err == nil {
			t.Errorf("retries %d: no error although the operation never ran", n)
		}
	}
	if err := retryOperation(context.Background(), logging.DefaultLogger(), 1, 0, op); err != nil || calls != 1 {
		t.Errorf("retries 1: err = %v, calls = %d, want one successful attempt", err, calls)
	}
}
