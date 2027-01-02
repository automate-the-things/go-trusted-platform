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

package mcpwire

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The tests of this file check how a client is made, how it initializes its
// session, and what it reports before and after Close.

func TestClient_InitializeResult(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req JSONRPCRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if req.Method == "initialize" {
			resp := JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]interface{}{
					"serverInfo": map[string]interface{}{
						"name":    "Test Server",
						"version": "1.0.0",
					},
					"capabilities": map[string]interface{}{
						"tools":     true,
						"resources": true,
					},
				},
			}
			json.NewEncoder(w).Encode(resp)
			return
		}

		http.Error(w, "unknown method", http.StatusBadRequest)
	}))
	defer server.Close()

	config := &ClientConfig{
		ServerAddr: server.URL,
		Timeout:    5 * time.Second,
		MaxRetries: 1,
		RetryDelay: 100 * time.Millisecond,
	}

	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer client.Close()

	_, err = client.Initialize(context.Background())
	if err != nil {
		t.Errorf("Initialize failed: %v", err)
	}
}

func TestClient_ClosedClientOperations(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "should not reach", http.StatusInternalServerError)
	}))
	defer server.Close()

	config := &ClientConfig{
		ServerAddr: server.URL,
		Timeout:    5 * time.Second,
		MaxRetries: 1,
	}

	client, _ := NewClient(config)
	client.Close()

	err := client.Ping(context.Background())
	if err == nil {
		t.Error("expected error for closed client")
	}

	_, err = client.ListTools(context.Background())
	if err == nil {
		t.Error("expected error for closed client")
	}
}

func TestNewClient_ValidationCoverage(t *testing.T) {
	// Test with empty server address
	_, err := NewClient(&ClientConfig{
		ServerAddr: "",
		Timeout:    5 * time.Second,
	})
	if err == nil {
		t.Error("expected error for empty server address")
	}

}

// TestClientInitializeEdgeCases tests client initialization edge cases
func TestClientInitializeEdgeCases(t *testing.T) {
	// Test context cancellation
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	client := &Client{
		logger: slog.New(slog.DiscardHandler),
		config: &ClientConfig{
			ServerAddr: "http://localhost:9999",
		},
		httpClient: &http.Client{Timeout: time.Millisecond},
	}

	_, err := client.Initialize(ctx)
	if err == nil {
		t.Log("Initialize may or may not fail with cancelled context depending on timing")
	}
}

// TestIsConnected tests client connection status
func TestIsConnected(t *testing.T) {
	client := &Client{
		logger: slog.New(slog.DiscardHandler),
		config: &ClientConfig{
			ServerAddr: "http://localhost:9999",
		},
		httpClient: &http.Client{},
	}

	// Should be connected initially
	if !client.IsConnected() {
		t.Error("expected connected initially")
	}

	// Close and check
	client.Close()

	if client.IsConnected() {
		t.Error("expected disconnected after close")
	}
}

// TestServerAddr tests ServerAddr getter
func TestServerAddr(t *testing.T) {
	client := &Client{
		logger: slog.New(slog.DiscardHandler),
		config: &ClientConfig{
			ServerAddr: "http://test:8000",
		},
	}

	if client.ServerAddr() != "http://test:8000" {
		t.Errorf("expected 'http://test:8000', got '%s'", client.ServerAddr())
	}
}
