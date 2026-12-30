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

package initrd

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// The tests in this file swap os.Stdin and os.Stdout, so none of them calls
// t.Parallel.

// runRecoveryMenu runs the menu with a deadline, so that a menu that does not
// stop at the end of its input fails the test instead of hanging it.
func runRecoveryMenu(t *testing.T) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	m := cov964bManager(t, &cov964bTPM{})
	var err error
	out := captureStdout(t, func() { err = m.InteractiveRecovery(ctx) })
	return out, err
}

func TestInteractiveRecoveryStopsAtTheEndOfTheInput(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		menus   int
		invalid int
	}{
		{"no input", "", 1, 0},
		{"after an invalid choice", "abc\n", 2, 1},
		{"after an empty line", "\n", 2, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out string
			var err error
			withStdin(t, tt.input, func() { out, err = runRecoveryMenu(t) })
			if !errors.Is(err, io.EOF) {
				t.Fatalf("InteractiveRecovery error = %v, want io.EOF", err)
			}
			if got := strings.Count(out, "Select option: "); got != tt.menus {
				t.Errorf("menu shown %d times, want %d", got, tt.menus)
			}
			if got := strings.Count(out, "Invalid input: "); got != tt.invalid {
				t.Errorf("%d invalid inputs reported, want %d", got, tt.invalid)
			}
		})
	}
}

func TestInteractiveRecoveryStopsWhenTheInputCannotBeRead(t *testing.T) {
	withStdin(t, "", func() {
		if err := os.Stdin.Close(); err != nil {
			t.Fatalf("close stdin: %v", err)
		}
		out, err := runRecoveryMenu(t)
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("InteractiveRecovery error = %v, want os.ErrClosed", err)
		}
		if got := strings.Count(out, "Select option: "); got != 1 {
			t.Errorf("menu shown %d times, want 1", got)
		}
	})
}

func TestInteractiveRecoveryStopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := cov964bManager(t, &cov964bTPM{})
	var err error
	withStdin(t, "0\n", func() {
		captureStdout(t, func() { err = m.InteractiveRecovery(ctx) })
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("InteractiveRecovery error = %v, want context.Canceled", err)
	}
}
