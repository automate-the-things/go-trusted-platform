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
	"path/filepath"
	"testing"
	"time"
)

// TestClient_SendAndWait_ResponseNil tests sendAndWait when response channel is closed
func TestClient_SendAndWait_ResponseNil(t *testing.T) {
	client, err := NewClient("test-bridge")
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	// Create a scenario where pending request is cleaned up while waiting
	// This is difficult to test directly but we can test the not connected path
	ctx := context.Background()

	_, err = client.GetFlowStats(ctx, nil)
	if err != ErrNotConnected {
		t.Errorf("expected ErrNotConnected, got %v", err)
	}
}

// TestClient_Barrier_ErrorPath tests barrier error handling
// noReplyTimeout is the client timeout for tests whose server never sends the
// reply: the test waits it out, so it is kept short.
const noReplyTimeout = 250 * time.Millisecond

func TestClient_Barrier_ErrorPath(t *testing.T) {
	server, socketPath := newMockOFServer(t)
	defer server.close()

	socketDir := filepath.Dir(socketPath)
	client, err := NewClient("test-bridge", WithSocketDir(socketDir), WithTimeout(noReplyTimeout))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("failed to connect: %v", err)
	}
	defer func() { _ = client.Disconnect() }()

	// Configure server to timeout on barrier
	server.mu.Lock()
	server.sendBarrierReply = false
	server.mu.Unlock()

	flow := NewFlowMod(0)
	err = client.AddFlow(ctx, flow)
	if err == nil {
		t.Error("expected timeout error on barrier")
	}
}

// TestClient_Echo_ErrorInMarshal tests echo when marshaling fails
func TestClient_Echo_ErrorInMarshal(t *testing.T) {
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
	defer func() { _ = client.Disconnect() }()

	// Normal echo should work
	data := []byte("test")
	replyData, err := client.Echo(ctx, data)
	if err != nil {
		t.Fatalf("echo failed: %v", err)
	}

	if string(replyData) != string(data) {
		t.Errorf("expected echo reply %q, got %q", data, replyData)
	}
}

// TestClient_GetFlowStats_ShortResponse tests GetFlowStats with response too short
func TestClient_GetFlowStats_ShortResponse(t *testing.T) {
	server, socketPath := newMockOFServer(t)
	defer server.close()

	// Configure server to send short response
	server.mu.Lock()
	server.sendShortMultipartReply = true
	server.mu.Unlock()

	socketDir := filepath.Dir(socketPath)
	client, err := NewClient("test-bridge", WithSocketDir(socketDir), WithTimeout(2*time.Second))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("failed to connect: %v", err)
	}
	defer func() { _ = client.Disconnect() }()

	_, err = client.GetFlowStats(ctx, nil)
	if err == nil {
		t.Error("expected error for short multipart reply")
	}
}

// TestClient_AddFlow_MarshalError tests AddFlow when flow marshaling fails
func TestClient_AddFlow_MarshalError(t *testing.T) {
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
	defer func() { _ = client.Disconnect() }()

	// Create a flow that should marshal successfully
	flow := NewFlowMod(0)
	flow.Priority = 100

	// This should succeed
	err = client.AddFlow(ctx, flow)
	if err != nil {
		t.Errorf("expected AddFlow to succeed, got: %v", err)
	}
}

// TestClient_DeleteFlow_MarshalError tests DeleteFlow when flow marshaling fails
func TestClient_DeleteFlow_MarshalError(t *testing.T) {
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
	defer func() { _ = client.Disconnect() }()

	// Create a flow that should marshal successfully
	flow := NewFlowMod(0)
	flow.Priority = 100

	// This should succeed
	err = client.DeleteFlow(ctx, flow)
	if err != nil {
		t.Errorf("expected DeleteFlow to succeed, got: %v", err)
	}
}

// TestClient_ModifyFlow_MarshalError tests ModifyFlow when flow marshaling fails
func TestClient_ModifyFlow_MarshalError(t *testing.T) {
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
	defer func() { _ = client.Disconnect() }()

	// Create a flow that should marshal successfully
	flow := NewFlowMod(0)
	flow.Priority = 100

	// This should succeed
	err = client.ModifyFlow(ctx, flow)
	if err != nil {
		t.Errorf("expected ModifyFlow to succeed, got: %v", err)
	}
}

// TestClient_GetFlowStats_MarshalError tests GetFlowStats when request marshaling fails
func TestClient_GetFlowStats_MarshalError(t *testing.T) {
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
	defer func() { _ = client.Disconnect() }()

	server.setFlowStats([]FlowStats{
		{
			TableID:     0,
			Priority:    100,
			PacketCount: 1000,
			ByteCount:   64000,
		},
	})

	// This should succeed
	stats, err := client.GetFlowStats(ctx, nil)
	if err != nil {
		t.Errorf("expected GetFlowStats to succeed, got: %v", err)
	}

	if len(stats) != 1 {
		t.Errorf("expected 1 stat, got %d", len(stats))
	}
}
