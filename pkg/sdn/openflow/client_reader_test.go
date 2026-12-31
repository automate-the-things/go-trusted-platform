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

// TestClient_HandleMessage_EchoRequestResponse tests echo request auto-reply
func TestClient_HandleMessage_EchoRequestResponse(t *testing.T) {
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

	// Server will send echo request
	server.mu.Lock()
	server.sendEchoRequest = true
	server.mu.Unlock()

	// Wait for the client's auto-reply to arrive, then assert it did.
	//
	// This test previously slept 500ms and asserted NOTHING — its own comment
	// said the reply "would be in server's received messages", but the mock
	// dropped OFPTEchoReply into its unhandled-type branch, so there was
	// nothing to check. The mock now records echo replies, which is what the
	// comment was asking for (#262).
	server.awaitArrivals(t, "client did not send an echo reply",
		func() bool { return server.getReceivedEchoReplies() > 0 })

	if got := server.getReceivedEchoReplies(); got != 1 {
		t.Errorf("echo replies = %d, want 1: the client must auto-reply to an echo request", got)
	}
}

// TestClient_HandleMessage_ErrorResponse tests OFError handling in handleMessage
func TestClient_HandleMessage_ErrorResponse(t *testing.T) {
	server, socketPath := newMockOFServer(t)
	defer server.close()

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

	// Configure server to send error on barrier (which is called after flow mod)
	server.mu.Lock()
	server.respondWithError = true
	server.errorType = OFPETFlowModFailed
	server.errorCode = 1 // Table full
	server.mu.Unlock()

	flow := NewFlowMod(0)
	flow.Priority = 100
	err = client.AddFlow(ctx, flow)

	// Should receive an error through the handleMessage path
	if err == nil {
		t.Error("expected error from flow mod, got nil")
	}
}

// TestClient_Reader_ShortHeader tests reader handling incomplete header reads
func TestClient_Reader_ShortHeader(t *testing.T) {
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

	// Configure server to send incomplete data. Until #262 this flag was
	// declared, set here, and READ BY NOTHING — the test slept and asserted
	// nothing, so the reader's short-header path was never exercised.
	server.mu.Lock()
	server.sendIncompleteHeader = true
	server.mu.Unlock()

	// The fault must actually reach the wire first: "the client survived X"
	// is vacuous if X was never sent, which is exactly what these tests did
	// before #262.
	server.awaitInjected(t)

	// A truncated header means the peer died mid-write, so the correct
	// outcome is a clean exit, not survival: the reader must notice the
	// stream ended rather than blocking forever for the missing bytes. The
	// failing round trip is both the wait and the assertion.
	echoCtx, cancel := context.WithTimeout(ctx, ofDeadline)
	defer cancel()
	if _, err := client.Echo(echoCtx, []byte("after-truncation")); err == nil {
		t.Error("an echo after a truncated header and close must fail, not succeed")
	}

	_ = client.Disconnect()
}

// TestClient_Reader_InvalidHeader tests reader handling header parsing errors
func TestClient_Reader_InvalidHeader(t *testing.T) {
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

	// Configure server to send a malformed header. Same as above: the flag
	// was set and never read before #262.
	server.mu.Lock()
	server.sendMalformedHeader = true
	server.mu.Unlock()

	// The fault must actually reach the wire first: "the client survived X"
	// is vacuous if X was never sent, which is exactly what these tests did
	// before #262.
	server.awaitInjected(t)

	// A real round trip is then the synchronisation point AND the assertion:
	// if the reader mishandled the bad input it would have wedged or exited,
	// and this echo would time out. No sleep anywhere.
	echoCtx, cancel := context.WithTimeout(ctx, ofDeadline)
	defer cancel()
	if _, err := client.Echo(echoCtx, []byte("still-alive")); err != nil {
		t.Fatalf("client did not survive %s: %v", "a malformed header", err)
	}
	if !client.IsConnected() {
		t.Errorf("client reports disconnected after %s", "a malformed header")
	}

	_ = client.Disconnect()
}

// TestClient_Reader_EOF tests reader handling EOF
func TestClient_Reader_EOF(t *testing.T) {
	server, socketPath := newMockOFServer(t)

	socketDir := filepath.Dir(socketPath)
	client, err := NewClient("test-bridge", WithSocketDir(socketDir))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("failed to connect: %v", err)
	}

	// Close server to cause EOF
	server.close()

	// The failing round trip is both the wait and the assertion: an echo
	// against a closed peer must return an error rather than hang. The
	// previous form slept 300ms and asserted nothing, so a reader that
	// wedged on EOF would have passed (#262).
	echoCtx, cancel := context.WithTimeout(ctx, ofDeadline)
	defer cancel()
	if _, err := client.Echo(echoCtx, []byte("after-eof")); err == nil {
		t.Error("an echo against a closed server must fail, not succeed")
	}

	_ = client.Disconnect()
}

// TestClient_Reader_Timeout tests reader handling read timeouts
func TestClient_Reader_Timeout(t *testing.T) {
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

	// The reader sets a read deadline per iteration; a deadline expiring on
	// an idle connection is normal and must not tear the session down. Two
	// round trips prove the client is still usable after the reader has cycled
	// through timeouts, which sleeping 300ms and asserting nothing did not.
	echoCtx, cancel := context.WithTimeout(ctx, ofDeadline)
	defer cancel()
	for i := 0; i < 2; i++ {
		if _, err := client.Echo(echoCtx, []byte("idle")); err != nil {
			t.Fatalf("echo %d failed while the reader was idling on timeouts: %v", i+1, err)
		}
	}
	if !client.IsConnected() {
		t.Error("an idle read timeout must not disconnect the client")
	}

	_ = client.Disconnect()
}

// TestClient_HandleMessage_UnknownXid tests handleMessage with unknown transaction ID
func TestClient_HandleMessage_UnknownXid(t *testing.T) {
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

	// Configure server to send a reply nobody is waiting on. The flag was
	// set and never read before #262, so unknown-xid dispatch was untested.
	server.mu.Lock()
	server.sendUnknownXid = true
	server.mu.Unlock()

	// The fault must actually reach the wire first: "the client survived X"
	// is vacuous if X was never sent, which is exactly what these tests did
	// before #262.
	server.awaitInjected(t)

	// A real round trip is then the synchronisation point AND the assertion:
	// if the reader mishandled the bad input it would have wedged or exited,
	// and this echo would time out. No sleep anywhere.
	echoCtx, cancel := context.WithTimeout(ctx, ofDeadline)
	defer cancel()
	if _, err := client.Echo(echoCtx, []byte("still-alive")); err != nil {
		t.Fatalf("client did not survive %s: %v", "an unknown xid", err)
	}
	if !client.IsConnected() {
		t.Errorf("client reports disconnected after %s", "an unknown xid")
	}

	_ = client.Disconnect()
}
