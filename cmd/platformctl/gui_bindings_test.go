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
	"testing"
)

// TestNewGUIBindingsExposesIDevID pins that the desktop window binds the
// IDevID service for its Identity view (row #2055), on the shared connection.
func TestNewGUIBindingsExposesIDevID(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn, bindings := newGUIBindings(logger)

	var found *IDevIDBinding
	for _, b := range bindings {
		if idb, ok := b.(*IDevIDBinding); ok {
			if found != nil {
				t.Fatal("IDevIDBinding is bound twice")
			}
			found = idb
		}
	}
	if found == nil {
		t.Fatal("newGUIBindings does not bind IDevIDBinding")
	}
	if found.conn != conn {
		t.Error("IDevIDBinding does not share the window's connection binding")
	}
}

// The desktop window exposes the Registry binding to its frontend, sharing
// the window's connection. Without it window.go.main.RegistryBinding is
// undefined in the real app and the Registry view throws on mount.
func TestNewGUIBindings_ExposesTheRegistryBinding(t *testing.T) {
	conn, bindings := newGUIBindings(slog.New(slog.NewTextHandler(io.Discard, nil)))

	var registry *RegistryBinding
	for _, b := range bindings {
		if found, ok := b.(*RegistryBinding); ok {
			registry = found
		}
	}
	if registry == nil {
		t.Fatalf("bindings = %T, want a *RegistryBinding among them", bindings)
	}
	if registry.conn != conn {
		t.Fatalf("registry binding conn = %p, want the window's connection %p", registry.conn, conn)
	}
}
