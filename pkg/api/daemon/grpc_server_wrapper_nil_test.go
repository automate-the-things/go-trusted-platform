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
	"net"
	"testing"

	"google.golang.org/grpc"
)

// =============================================================================
// Test gRPC Server wrapper
// =============================================================================

func TestFinalCov_GRPCServerWrapper_Serve_NilServer(t *testing.T) {
	wrapper := &grpcServerWrapper{server: nil}

	// Create a dummy listener
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to create listener: %v", err)
	}
	defer listener.Close()

	err = wrapper.Serve(listener)
	if err == nil {
		t.Error("Serve() with nil server should return error")
	}

	if _, ok := err.(ErrGRPCServerNotConfigured); !ok {
		t.Errorf("Expected ErrGRPCServerNotConfigured, got %T: %v", err, err)
	}
}

func TestFinalCov_GRPCServerWrapper_Methods(t *testing.T) {
	// Create a real gRPC server for testing
	grpcServer := grpc.NewServer()
	wrapper := &grpcServerWrapper{server: grpcServer}

	// Test Unwrap
	unwrapped := wrapper.Unwrap()
	if unwrapped != grpcServer {
		t.Error("Unwrap() should return the underlying server")
	}

	// Test GracefulStop on non-nil server
	wrapper.GracefulStop()

	// Test Stop on non-nil server
	wrapper.Stop()

	// Note: RegisterService requires valid desc and impl, so we don't test it here
	// to avoid nil pointer panics. The nil server case is tested separately.
}

func TestFinalCov_GRPCServerWrapper_NilServer(t *testing.T) {
	wrapper := &grpcServerWrapper{server: nil}

	// These should be safe to call with nil server
	wrapper.GracefulStop()
	wrapper.Stop()
	wrapper.RegisterService(nil, nil)

	// Unwrap should return nil
	if wrapper.Unwrap() != nil {
		t.Error("Unwrap() should return nil for nil server")
	}
}
