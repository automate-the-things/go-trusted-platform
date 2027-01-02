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

package commands

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
)

// TestWireSDNOnConfig_HandsOverTheApplicationsAllocator checks the helper
// both run paths call (runWithWebservices and runDaemonOnly): the daemon
// gets the application's own allocator, the same value and not a second one.
func TestWireSDNOnConfig_HandsOverTheApplicationsAllocator(t *testing.T) {
	allocator := backends.NewMemoryBackend()
	a := &app.App{}
	a.SetIPAMAllocator(allocator)
	cfg := daemon.DefaultConfig()

	wireSDNOnConfig(a, cfg)

	assert.Same(t, allocator, cfg.IPAMAllocator)
}

// TestWireSDNOnConfig_NoAllocatorLeavesNone checks that an application whose
// SDN start built no allocator leaves a nil interface, not a typed nil: the
// daemon compares the field with nil to choose pools from memory.
func TestWireSDNOnConfig_NoAllocatorLeavesNone(t *testing.T) {
	cfg := daemon.DefaultConfig()
	cfg.IPAMAllocator = backends.NewMemoryBackend()

	wireSDNOnConfig(&app.App{}, cfg)

	// assert.Nil also accepts a typed nil.
	assert.True(t, cfg.IPAMAllocator == nil)
}

func TestWireSDNOnConfig_NilAppOrConfigIsANoOp(t *testing.T) {
	allocator := backends.NewMemoryBackend()
	cfg := daemon.DefaultConfig()
	cfg.IPAMAllocator = allocator

	assert.NotPanics(t, func() { wireSDNOnConfig(nil, cfg) })
	assert.NotPanics(t, func() { wireSDNOnConfig(&app.App{}, nil) })
	assert.Same(t, allocator, cfg.IPAMAllocator)
}
