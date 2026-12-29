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
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// The command line is the one platformctl's kube group passes.
func TestRunRefusesBadCommandLines(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "kubeconfig")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "usage:"},
		{[]string{"list"}, "usage:"},
		{[]string{"read", "--bogus"}, "usage:"},
		{[]string{"read", "extra"}, "usage:"},
		{[]string{"read"}, "--kubeconfig is required"},
		{[]string{"read", "--kubeconfig", missing, "--context", "c", "--namespace", "n"}, "kubeconfig " + missing},
	} {
		err := run(context.Background(), tc.args, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("run %v: got %v, want %q", tc.args, err, tc.want)
		}
	}
}
