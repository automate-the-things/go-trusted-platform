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

package daemon

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAutoStartServices_EmptyServicesMap(t *testing.T) {
	config := testConfig("/tmp/test-autostart-empty.sock")
	config.Services = map[string]ServiceConfig{}

	d, err := New(config)
	require.NoError(t, err)
	defer d.ForceStop()

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	assert.True(t, d.IsRunning())

	_ = d.Stop(ctx)
}

func TestAutoStartServices_DisabledService(t *testing.T) {
	config := testConfig("/tmp/test-autostart-disabled.sock")
	config.Services = map[string]ServiceConfig{
		"tpm": {
			Enabled:    false, // Disabled
			AutoStart:  true,
			Timeout:    5 * time.Second,
			MaxRetries: 3,
		},
	}

	// autoStarted closes once the auto-start pass has completed, which is
	// what makes the zero-count assertion below meaningful.
	autoStarted := make(chan struct{})
	var autoStartOnce sync.Once
	d, err := New(config, withAutoStartObserver(func() {
		autoStartOnce.Do(func() { close(autoStarted) })
	}))
	require.NoError(t, err)
	defer d.ForceStop()

	// Register a mock service
	svc := newMockService("tpm")
	err = d.RegisterService(svc)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// Wait for a COMPLETED auto-start pass; see the note in the disabled-service
	// test in daemon_extended_test.go. A zero count only means something once
	// the pass has provably run.
	<-autoStarted

	// Service should NOT have been started (disabled)
	assert.Equal(t, int32(0), svc.startCount.Load())

	_ = d.Stop(ctx)
}

func TestAutoStartServices_AutoStartFalse(t *testing.T) {
	config := testConfig("/tmp/test-autostart-false.sock")
	config.Services = map[string]ServiceConfig{
		"tpm": {
			Enabled:    true,
			AutoStart:  false, // Not auto-start
			Timeout:    5 * time.Second,
			MaxRetries: 3,
		},
	}

	// autoStarted closes once the auto-start pass has completed, which is
	// what makes the zero-count assertion below meaningful.
	autoStarted := make(chan struct{})
	var autoStartOnce sync.Once
	d, err := New(config, withAutoStartObserver(func() {
		autoStartOnce.Do(func() { close(autoStarted) })
	}))
	require.NoError(t, err)
	defer d.ForceStop()

	// Register a mock service
	svc := newMockService("tpm")
	err = d.RegisterService(svc)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// Wait for a COMPLETED auto-start pass; a zero count is only meaningful
	// once the pass has provably run.
	<-autoStarted

	// Service should NOT have been started (auto-start is false)
	assert.Equal(t, int32(0), svc.startCount.Load())

	_ = d.Stop(ctx)
}

func TestAutoStartServices_UnregisteredService(t *testing.T) {
	config := testConfig("/tmp/test-autostart-unreg.sock")
	config.Services = map[string]ServiceConfig{
		"unregistered": {
			Enabled:    true,
			AutoStart:  true,
			Timeout:    5 * time.Second,
			MaxRetries: 3,
		},
	}

	d, err := New(config)
	require.NoError(t, err)
	defer d.ForceStop()

	// Do NOT register the service
	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// Daemon should still be running
	assert.True(t, d.IsRunning())

	_ = d.Stop(ctx)
}
