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

package openflow

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// TestClient_Connect_AlreadyConnected tests connecting when already connected
func TestClient_Connect_AlreadyConnected(t *testing.T) {
	server, socketPath := newMockOFServer(t)
	defer server.close()

	socketDir := filepath.Dir(socketPath)
	client, err := NewClient("test-bridge", WithSocketDir(socketDir))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	ctx := context.Background()

	// First connection
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("first connect failed: %v", err)
	}
	defer func() { _ = client.Disconnect() }()

	// Second connection should return nil immediately
	err = client.Connect(ctx)
	if err != nil {
		t.Errorf("connect when already connected should succeed: %v", err)
	}
}

// TestClient_Handshake_ContextCancelled tests handshake with cancelled context
func TestClient_Handshake_ContextCancelled(t *testing.T) {
	server, socketPath := newMockOFServer(t)
	defer server.close()

	// Stall the server so it never answers before the deadline
	server.mu.Lock()
	server.stallResponses = true
	server.mu.Unlock()

	socketDir := filepath.Dir(socketPath)
	client, err := NewClient("test-bridge", WithSocketDir(socketDir))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	// Create context that cancels immediately
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	err = client.Connect(ctx)
	if err == nil {
		t.Error("expected error due to context cancellation")
		_ = client.Disconnect()
	}
}

// TestClient_Handshake_WrongHelloType tests handshake receiving wrong message type
func TestClient_Handshake_WrongHelloType(t *testing.T) {
	server, socketPath := newMockOFServer(t)
	defer server.close()

	// Configure server to send wrong message type instead of hello
	server.mu.Lock()
	server.sendWrongHelloType = true
	server.mu.Unlock()

	socketDir := filepath.Dir(socketPath)
	client, err := NewClient("test-bridge", WithSocketDir(socketDir), WithTimeout(noReplyTimeout))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	ctx := context.Background()
	err = client.Connect(ctx)
	if err == nil {
		t.Error("expected error for wrong hello type")
		_ = client.Disconnect()
	}
}

// TestClient_Handshake_WrongFeaturesReplyType tests receiving wrong features reply
func TestClient_Handshake_WrongFeaturesReplyType(t *testing.T) {
	server, socketPath := newMockOFServer(t)
	defer server.close()

	// Configure server to send wrong message type for features reply
	server.mu.Lock()
	server.sendWrongFeaturesType = true
	server.mu.Unlock()

	socketDir := filepath.Dir(socketPath)
	client, err := NewClient("test-bridge", WithSocketDir(socketDir), WithTimeout(2*time.Second))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	ctx := context.Background()
	err = client.Connect(ctx)
	if err == nil {
		_ = client.Disconnect()
		t.Fatal("expected error for wrong features reply type")
	}
	if !errors.Is(err, ErrNoFeatures) {
		t.Fatalf("Connect() error = %v, want ErrNoFeatures", err)
	}
}

// TestClient_Disconnect_MultipleTimes tests calling Disconnect multiple times
func TestClient_Disconnect_MultipleTimes(t *testing.T) {
	server, socketPath := newMockOFServer(t)
	defer server.close()

	socketDir := filepath.Dir(socketPath)
	client, err := NewClient("test-bridge", WithSocketDir(socketDir))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("failed to connect: %v", err)
	}

	// First disconnect
	if err := client.Disconnect(); err != nil {
		t.Errorf("first disconnect failed: %v", err)
	}

	// Second disconnect should be safe
	if err := client.Disconnect(); err != nil {
		t.Errorf("second disconnect failed: %v", err)
	}

	// Third disconnect
	if err := client.Disconnect(); err != nil {
		t.Errorf("third disconnect failed: %v", err)
	}
}
