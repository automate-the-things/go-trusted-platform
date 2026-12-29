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

package device

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestListCommand_InvalidPagination proves that a page or page size below one
// is refused with the typed error before any connection is attempted.
func TestListCommand_InvalidPagination(t *testing.T) {
	for _, tc := range []struct {
		name       string
		args       []string
		page, size int
	}{
		{"page size zero", []string{"--page-size", "0"}, 1, 0},
		{"page size negative", []string{"--page-size=-5"}, 1, -5},
		{"page zero", []string{"--page", "0"}, 0, 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newListCommand(func() *cli.CommonFlags { return nil })
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			var invalid ErrInvalidPagination
			if !errors.As(err, &invalid) || invalid.Page != tc.page || invalid.PageSize != tc.size {
				t.Fatalf("err = %v, want ErrInvalidPagination{Page: %d, PageSize: %d}", err, tc.page, tc.size)
			}
		})
	}
}
