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
)

// =============================================================================
// Test TenantService additional paths
// =============================================================================

func TestFinalCov_TenantService_RegisterGRPCServices_NilServer(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))

	svc := &TenantService{
		logger: logger,
		app:    nil,
	}

	// Test nil server path - this is the first check in RegisterGRPCServices
	err := svc.RegisterGRPCServices(nil)
	if err == nil {
		t.Error("RegisterGRPCServices(nil) should return error")
	}

	if invalidCfg, ok := err.(ErrInvalidConfig); ok {
		if invalidCfg.Reason != "gRPC server is required" {
			t.Errorf("Expected 'gRPC server is required', got '%s'", invalidCfg.Reason)
		}
	} else {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

func TestFinalCov_TenantService_StartStopIdempotent(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))

	svc := &TenantService{
		logger: logger,
	}

	ctx := context.Background()

	// Start twice, stop twice - should be idempotent
	_ = svc.Start(ctx)
	_ = svc.Start(ctx) // Second start should be no-op

	if !svc.IsRunning() {
		t.Error("should be running after start")
	}

	_ = svc.Stop(ctx)
	_ = svc.Stop(ctx) // Second stop should be no-op

	if svc.IsRunning() {
		t.Error("should not be running after stop")
	}
}

func TestFinalCov_TenantService_Name(t *testing.T) {
	svc := &TenantService{}

	if name := svc.Name(); name != "tenant" {
		t.Errorf("Name() = %s, want tenant", name)
	}
}

func TestFinalCov_TenantService_TenantManager(t *testing.T) {
	svc := &TenantService{
		tenantManager: nil,
	}

	// Should return nil when not set
	if svc.TenantManager() != nil {
		t.Error("TenantManager() should return nil when not set")
	}
}
