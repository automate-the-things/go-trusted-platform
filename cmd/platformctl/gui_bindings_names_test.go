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
	"reflect"
	"slices"
	"testing"
)

// Wails exposes each bound struct to the frontend as window.go.main.<Type>.
// The desktop frontend, now in trusted-platform-console, calls exactly these
// names; this test pins them so a rename here is a deliberate change to that
// contract.
func TestGUIBindingNamesMatchFrontendE2E(t *testing.T) {
	_, bindings := newGUIBindings(slog.New(slog.NewTextHandler(io.Discard, nil)))

	names := make([]string, 0, len(bindings))
	for _, b := range bindings {
		names = append(names, reflect.TypeOf(b).Elem().Name())
	}
	want := []string{"ConnectionBinding", "DaemonBinding", "CABinding", "BMCBinding", "IDevIDBinding", "InvitationBinding", "EABBinding", "RegistryBinding", "ProxyBinding"}
	if !slices.Equal(names, want) {
		t.Fatalf("newGUIBindings binds %v, the frontend calls %v", names, want)
	}
}
