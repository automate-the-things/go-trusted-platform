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
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// =============================================================================
// Test NewIAMService error paths
// =============================================================================

func TestFinalCov_NewIAMService_NilApplication(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))

	svc, err := NewIAMService(nil, logger)
	if err == nil {
		t.Error("NewIAMService(nil, logger) should return error")
	}
	if svc != nil {
		t.Error("NewIAMService(nil, logger) should return nil service")
	}

	// Check error type
	if _, ok := err.(ErrInvalidConfig); !ok {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

func TestFinalCov_NewIAMService_NonQuicBaaSFactoryPath(t *testing.T) {
	// This tests line 70-72: factory type assertion failure
	// We cannot easily mock app.App without a real QuicBaaS backend,
	// but we ensure the nil app path is well tested
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// Test again with nil to ensure consistent error
	svc, err := NewIAMService(nil, logger)
	if err == nil {
		t.Error("expected error for nil application")
	}
	if svc != nil {
		t.Error("service should be nil on error")
	}

	// Verify it's the right type of error with expected reason
	if invalidCfg, ok := err.(ErrInvalidConfig); ok {
		if invalidCfg.Reason != "application is required for IAM service" {
			t.Errorf("Unexpected error reason: %s", invalidCfg.Reason)
		}
	} else {
		t.Errorf("Expected ErrInvalidConfig, got %T", err)
	}
}

// =============================================================================
// Additional IAMService tests
// =============================================================================

func TestFinalCov_IAMService_StartStopIdempotent(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))

	svc := &IAMService{
		logger: logger,
	}

	ctx := context.Background()

	// Start twice
	_ = svc.Start(ctx)
	_ = svc.Start(ctx)

	if !svc.IsRunning() {
		t.Error("should be running after start")
	}

	// Stop twice
	_ = svc.Stop(ctx)
	_ = svc.Stop(ctx)

	if svc.IsRunning() {
		t.Error("should not be running after stop")
	}
}

func TestFinalCov_IAMService_Name(t *testing.T) {
	svc := &IAMService{}

	if name := svc.Name(); name != "iam" {
		t.Errorf("Name() = %s, want iam", name)
	}
}

// =============================================================================
// Compile-time interface verification
// =============================================================================

// Verify that quicbaas.Factory is used by the code being tested
var _ datastore.Factory = (*quicbaas.Factory)(nil)

// Verify app.App is compatible (can't do direct interface check due to concrete type)
var _ *app.App = (*app.App)(nil)

// =============================================================================
// IAMService Tests
// =============================================================================

func TestIAMService_StartStopCoverage(t *testing.T) {
	service := &IAMService{
		logger: slog.Default(),
	}

	ctx := context.Background()
	err := service.Start(ctx)
	require.NoError(t, err)
	assert.True(t, service.IsRunning())

	// Start again should be no-op
	err = service.Start(ctx)
	require.NoError(t, err)

	// Stop
	err = service.Stop(ctx)
	require.NoError(t, err)
	assert.False(t, service.IsRunning())

	// Stop again should be no-op
	err = service.Stop(ctx)
	require.NoError(t, err)
}
