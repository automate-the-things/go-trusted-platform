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

package jsonfile

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
)

func TestErrors_MessagesAndUnwrap(t *testing.T) {
	cfg := ErrInvalidConfig{Field: "Dir", Reason: "cannot be empty"}
	if got, want := cfg.Error(), "jsonfile: Dir: cannot be empty"; got != want {
		t.Fatalf("ErrInvalidConfig.Error() = %q, want %q", got, want)
	}
	ioErr := ErrIO{Op: "open", Path: "/x", Err: fs.ErrPermission}
	if got := ioErr.Error(); !strings.Contains(got, "jsonfile: open /x:") {
		t.Fatalf("ErrIO.Error() = %q", got)
	}
	if !errors.Is(ioErr, fs.ErrPermission) {
		t.Fatal("ErrIO does not unwrap to its cause")
	}
}
