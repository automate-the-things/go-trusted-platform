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
	"net"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/health"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
)

// TestQUICServerHealthChecker_RunningServer tests the QUIC health checker
// with a running server that has stats.
func TestQUICServerHealthChecker_RunningServer(t *testing.T) {
	t.Run("Check returns unhealthy when server not running", func(t *testing.T) {
		// Create a minimal QUIC server config with TLS
		bundle := testutil.GenerateTestTLSBundle(t)
		config := &quic.ServerConfig{
			ListenAddr: "127.0.0.1:0",
			TLSConfig:  bundle.ServerTLSConfig(),
		}
		server, err := quic.NewServer(config)
		if err != nil {
			t.Fatalf("Failed to create QUIC server: %v", err)
		}

		// Server is not started, so should be unhealthy
		checker := NewQUICServerHealthChecker(server)
		if checker == nil {
			t.Fatal("NewQUICServerHealthChecker returned nil for valid server")
		}

		result := checker.Check(context.Background())

		if result.Status != health.StatusUnhealthy {
			t.Errorf("Status = %v, want StatusUnhealthy", result.Status)
		}
		if result.Message != "QUIC server is not running" {
			t.Errorf("Message = %v, want 'QUIC server is not running'", result.Message)
		}
		if result.Details["running"] != false {
			t.Errorf("Details[running] = %v, want false", result.Details["running"])
		}
	})

	t.Run("constructor returns checker for valid server", func(t *testing.T) {
		bundle := testutil.GenerateTestTLSBundle(t)
		config := &quic.ServerConfig{
			ListenAddr: "127.0.0.1:0",
			TLSConfig:  bundle.ServerTLSConfig(),
		}
		server, err := quic.NewServer(config)
		if err != nil {
			t.Fatalf("Failed to create QUIC server: %v", err)
		}

		checker := NewQUICServerHealthChecker(server)
		if checker == nil {
			t.Error("NewQUICServerHealthChecker returned nil for valid server")
		}
	})

	t.Run("Check sets proper name", func(t *testing.T) {
		bundle := testutil.GenerateTestTLSBundle(t)
		config := &quic.ServerConfig{
			ListenAddr: "127.0.0.1:0",
			TLSConfig:  bundle.ServerTLSConfig(),
		}
		server, err := quic.NewServer(config)
		if err != nil {
			t.Fatalf("Failed to create QUIC server: %v", err)
		}

		checker := NewQUICServerHealthChecker(server)
		if checker.Name() != "quic" {
			t.Errorf("Name() = %v, want quic", checker.Name())
		}
	})
}

// TestMCPServiceHealthChecker_RunningServer tests the MCP health checker
// with various states.
func TestMCPServiceHealthChecker_RunningServer(t *testing.T) {
	t.Run("constructor returns checker for valid server", func(t *testing.T) {
		config := &mcp.Config{
			ServerName:    "Test MCP Server",
			ServerVersion: "1.0.0",
			Transport:     "http",
			HTTPAddr:      "127.0.0.1:0",
		}
		logger := logging.DefaultLogger()
		server := mcp.NewServer(nil, config, logger)

		checker := NewMCPServiceHealthChecker(server)
		if checker == nil {
			t.Error("NewMCPServiceHealthChecker returned nil for valid server")
		}
	})

	t.Run("Check sets duration and timestamps", func(t *testing.T) {
		config := &mcp.Config{
			ServerName:    "Test MCP Server",
			ServerVersion: "1.0.0",
			Transport:     "http",
			HTTPAddr:      "127.0.0.1:0",
		}
		logger := logging.DefaultLogger()
		server := mcp.NewServer(nil, config, logger)

		checker := NewMCPServiceHealthChecker(server)
		result := checker.Check(context.Background())

		if result.Duration <= 0 {
			t.Errorf("Duration = %v, want > 0", result.Duration)
		}
		if result.LastChecked.IsZero() {
			t.Error("LastChecked should not be zero")
		}
		if result.Details == nil {
			t.Error("Details should not be nil")
		}
	})
}

// TestRESTServiceHealthChecker_AdditionalCoverage tests additional REST paths.
func TestRESTServiceHealthChecker_AdditionalCoverage(t *testing.T) {
	t.Run("Check returns correct duration", func(t *testing.T) {
		config := &Config{
			RESTListenAddr: "127.0.0.1:0",
			RESTConfig:     RESTServerConfig{},
		}
		server := &RESTServer{
			config: config,
		}
		server.running.Store(true)

		checker := NewRESTServiceHealthChecker(server)
		result := checker.Check(context.Background())

		if result.Duration <= 0 {
			t.Errorf("Duration = %v, want > 0", result.Duration)
		}
	})
}

// TestQUICServerHealthChecker_HealthyServer tests the QUIC health checker
// against a server started on an ephemeral port.
func TestQUICServerHealthChecker_HealthyServer(t *testing.T) {
	t.Run("Check returns healthy when server is running", func(t *testing.T) {
		bundle := testutil.GenerateTestTLSBundle(t)
		config := &quic.ServerConfig{
			ListenAddr: "127.0.0.1:0",
			TLSConfig:  bundle.ServerTLSConfig(),
		}
		server, err := quic.NewServer(config)
		if err != nil {
			t.Fatalf("Failed to create QUIC server: %v", err)
		}
		if err := server.Start(); err != nil {
			t.Fatalf("Failed to start QUIC server: %v", err)
		}
		t.Cleanup(func() {
			if err := server.Stop(); err != nil {
				t.Errorf("Failed to stop QUIC server: %v", err)
			}
		})

		checker := NewQUICServerHealthChecker(server)
		result := checker.Check(context.Background())

		if result.Status != health.StatusHealthy {
			t.Errorf("Status = %v, want StatusHealthy", result.Status)
		}
		if result.Message != "QUIC server is healthy" {
			t.Errorf("Message = %v, want 'QUIC server is healthy'", result.Message)
		}
		if result.Details["running"] != true {
			t.Errorf("Details[running] = %v, want true", result.Details["running"])
		}
		// A server started on port 0 reports the port it bound.
		listenAddr, ok := result.Details["listen_addr"].(string)
		if !ok {
			t.Fatalf("Details[listen_addr] = %v, want a string", result.Details["listen_addr"])
		}
		host, port, err := net.SplitHostPort(listenAddr)
		if err != nil {
			t.Fatalf("Details[listen_addr] = %q: %v", listenAddr, err)
		}
		if host != "127.0.0.1" || port == "0" {
			t.Errorf("Details[listen_addr] = %q, want 127.0.0.1 with the bound port", listenAddr)
		}
		// Check that stats are included
		if _, ok := result.Details["active_connections"]; !ok {
			t.Error("Details[active_connections] should be set")
		}
		if _, ok := result.Details["total_connections"]; !ok {
			t.Error("Details[total_connections] should be set")
		}
		if _, ok := result.Details["requests_handled"]; !ok {
			t.Error("Details[requests_handled] should be set")
		}
		if _, ok := result.Details["errors"]; !ok {
			t.Error("Details[errors] should be set")
		}
		if _, ok := result.Details["response_time_ms"]; !ok {
			t.Error("Details[response_time_ms] should be set")
		}
	})
}

// TestMCPServiceHealthChecker_HealthyServer tests the MCP health checker
// against a server started on an ephemeral port.
func TestMCPServiceHealthChecker_HealthyServer(t *testing.T) {
	t.Run("Check returns healthy when server is running", func(t *testing.T) {
		// The HTTP transport is TLS-only; it refuses to start without a certificate.
		bundle := testutil.GenerateTestTLSBundle(t)
		config := &mcp.Config{
			ServerName:    "Test MCP Server",
			ServerVersion: "1.0.0",
			Transport:     "http",
			HTTPAddr:      "127.0.0.1:0",
			TLSConfig:     bundle.ServerTLSConfig(),
		}
		logger := logging.DefaultLogger()
		server := mcp.NewServer(nil, config, logger)
		if err := server.Start(); err != nil {
			t.Fatalf("Failed to start MCP server: %v", err)
		}
		t.Cleanup(func() {
			if err := server.Stop(); err != nil {
				t.Errorf("Failed to stop MCP server: %v", err)
			}
		})

		checker := NewMCPServiceHealthChecker(server)
		result := checker.Check(context.Background())

		if result.Status != health.StatusHealthy {
			t.Errorf("Status = %v, want StatusHealthy", result.Status)
		}
		if result.Message != "MCP server is healthy" {
			t.Errorf("Message = %v, want 'MCP server is healthy'", result.Message)
		}
		if result.Details["running"] != true {
			t.Errorf("Details[running] = %v, want true", result.Details["running"])
		}
		if _, ok := result.Details["response_time_ms"]; !ok {
			t.Error("Details[response_time_ms] should be set")
		}
	})
}
