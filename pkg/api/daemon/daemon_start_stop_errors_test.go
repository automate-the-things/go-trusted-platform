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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"context"
	"testing"
	"time"
)

// =============================================================================
// Test Daemon.New() additional validation paths
// =============================================================================

func TestFinalCov_New_InvalidShutdownTimeout(t *testing.T) {
	config := &Config{
		SocketPath:        "/tmp/test-finalcov-new-validate.sock",
		ShutdownTimeout:   -1 * time.Second, // Invalid
		SkipIAMValidation: true,
	}

	_, err := New(config)
	if err == nil {
		t.Error("New() should fail with invalid shutdown timeout")
	}

	if _, ok := err.(ErrInvalidConfig); !ok {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

func TestFinalCov_New_EmptySocketPath(t *testing.T) {
	config := &Config{
		SocketPath:        "", // Invalid empty path
		ShutdownTimeout:   30 * time.Second,
		SkipIAMValidation: true,
	}

	_, err := New(config)
	if err == nil {
		t.Error("New() should fail with empty socket path")
	}

	if _, ok := err.(ErrInvalidConfig); !ok {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

// =============================================================================
// Test Daemon Start/Stop edge cases
// =============================================================================

func TestFinalCov_Daemon_Start_AlreadyRunning(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-start-already.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer d.ForceStop()

	ctx := context.Background()

	// Start once
	err = d.Start(ctx)
	if err != nil {
		t.Fatalf("First Start() failed: %v", err)
	}

	// Start again should return ErrDaemonAlreadyRunning
	err = d.Start(ctx)
	if err == nil {
		t.Error("Second Start() should return error")
	}

	if _, ok := err.(ErrDaemonAlreadyRunning); !ok {
		t.Errorf("Expected ErrDaemonAlreadyRunning, got %T: %v", err, err)
	}
}

func TestFinalCov_Daemon_Stop_NotRunning(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-stop-notrunning.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Don't start, just try to stop
	ctx := context.Background()
	err = d.Stop(ctx)
	if err == nil {
		t.Error("Stop() on non-running daemon should return error")
	}

	if _, ok := err.(ErrDaemonNotRunning); !ok {
		t.Errorf("Expected ErrDaemonNotRunning, got %T: %v", err, err)
	}
}

func TestFinalCov_Daemon_ForceStop_NotRunning(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-forcestop-notrunning.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Don't start, just try to force stop
	err = d.ForceStop()
	if err == nil {
		t.Error("ForceStop() on non-running daemon should return error")
	}

	if _, ok := err.(ErrDaemonNotRunning); !ok {
		t.Errorf("Expected ErrDaemonNotRunning, got %T: %v", err, err)
	}
}
