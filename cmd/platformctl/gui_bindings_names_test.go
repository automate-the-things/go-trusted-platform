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
	"io"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Wails exposes each bound struct to the frontend as window.go.main.<Type>.
// The desktop end-to-end frontend test (frontend/src/App.test.ts) mocks
// exactly those names; this test keeps its GO_BOUND_BINDINGS line and
// newGUIBindings in step, so the frontend test drives the names the window
// really binds.
func TestGUIBindingNamesMatchFrontendE2E(t *testing.T) {
	_, bindings := newGUIBindings(slog.New(slog.NewTextHandler(io.Discard, nil)))

	names := make([]string, 0, len(bindings))
	for _, b := range bindings {
		names = append(names, "'"+reflect.TypeOf(b).Elem().Name()+"'")
	}
	want := "const GO_BOUND_BINDINGS = [" + strings.Join(names, ", ") + "];"

	src, err := os.ReadFile("frontend/src/App.test.ts")
	if err != nil {
		t.Fatalf("read the frontend end-to-end test: %v", err)
	}
	if !strings.Contains(string(src), want) {
		t.Fatalf("frontend/src/App.test.ts does not declare %q: the frontend test must mock the bindings newGUIBindings binds", want)
	}
}
