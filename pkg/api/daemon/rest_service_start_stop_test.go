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
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestRESTServerStart_AlreadyRunning(t *testing.T) {
	config := DefaultConfig()
	config.SkipIAMValidation = true // lifecycle test: the REST auth gate (#550) is not under test here
	config.RESTListenAddr = "127.0.0.1:0"
	cert := sharedTestTLSCertificate()
	config.TLSCertificate = &cert
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	// Start the server
	if err := server.Start(); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	// Start binds synchronously and marks the server running before it
	// returns, so a second Start is refused at once.
	// Try to start again - should return error
	err = server.Start()
	if err == nil {
		t.Error("expected error for already running server")
	}

	var alreadyRunningErr ErrRESTServerAlreadyRunning
	if _, ok := err.(ErrRESTServerAlreadyRunning); !ok {
		t.Errorf("expected ErrRESTServerAlreadyRunning, got %T", err)
	}
	_ = alreadyRunningErr

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Stop(ctx)
}

func TestRESTServerStart_InvalidTLSCerts(t *testing.T) {
	config := DefaultConfig()
	config.RESTListenAddr = "127.0.0.1:0"
	config.RESTTLSCertFile = "/nonexistent/cert.pem"
	config.RESTTLSKeyFile = "/nonexistent/key.pem"

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	err = server.Start()
	if err == nil {
		t.Error("expected error for invalid TLS certs")
	}

	if server.IsRunning() {
		t.Error("server should not be running")
	}
}

func TestRESTServerStart_WithoutTLS(t *testing.T) {
	// Fail-closed contract (#32): absent TLS material the REST server
	// refuses to start with a typed error instead of serving plaintext.
	config := DefaultConfig()
	config.SkipIAMValidation = true // lifecycle test: the REST auth gate (#550) is not under test here
	config.RESTListenAddr = "127.0.0.1:0"

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	err = server.Start()
	if err == nil {
		t.Fatal("Start() must fail closed without TLS material")
	}
	var startFailed ErrRESTServerStartFailed
	if !errors.As(err, &startFailed) {
		t.Errorf("expected ErrRESTServerStartFailed, got %T", err)
	}
	if server.IsRunning() {
		t.Error("server must not be running after a fail-closed start")
	}
}

func TestRESTServerStop_NotRunning(t *testing.T) {
	config := DefaultConfig()
	config.RESTListenAddr = "127.0.0.1:0"

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	ctx := context.Background()
	err = server.Stop(ctx)
	if err == nil {
		t.Error("expected error for server not running")
	}

	if _, ok := err.(ErrRESTServerNotRunning); !ok {
		t.Errorf("expected ErrRESTServerNotRunning, got %T", err)
	}
}

func TestRESTServerForceStop_NotRunning(t *testing.T) {
	config := DefaultConfig()
	config.RESTListenAddr = "127.0.0.1:0"

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	err = server.ForceStop()
	if err == nil {
		t.Error("expected error for server not running")
	}

	if _, ok := err.(ErrRESTServerNotRunning); !ok {
		t.Errorf("expected ErrRESTServerNotRunning, got %T", err)
	}
}

func TestRESTCov_ServerRouter(t *testing.T) {
	config := DefaultConfig()
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	router := server.Router()
	if router == nil {
		t.Error("expected non-nil router")
	}
}
