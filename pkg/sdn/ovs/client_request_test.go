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

package ovs

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClientCallEdgeCases tests edge cases in the call method
func TestClientCallEdgeCases(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	server.Start()

	t.Run("call with context cancellation", func(t *testing.T) {
		client, err := NewClient(socketPath)
		require.NoError(t, err)
		defer func() {
			if err := client.Close(); err != nil {
				t.Logf("cleanup: %v", err)
			}
		}()

		ctx := context.Background()
		err = client.Connect(ctx)
		require.NoError(t, err)

		// Create cancelled context
		cancelCtx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err = client.call(cancelCtx, "echo", []interface{}{})
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
	})

	t.Run("call returns error on expired context", func(t *testing.T) {
		client, err := NewClient(socketPath)
		require.NoError(t, err)
		defer func() {
			if err := client.Close(); err != nil {
				t.Logf("cleanup: %v", err)
			}
		}()

		ctx := context.Background()
		err = client.Connect(ctx)
		require.NoError(t, err)

		// Create context with very short timeout that will already be expired
		timeoutCtx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
		defer cancel()

		// Wait for the context to expire
		<-timeoutCtx.Done()

		_, err = client.call(timeoutCtx, "list_dbs", []interface{}{})
		require.Error(t, err)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("call when not connected", func(t *testing.T) {
		client, err := NewClient(filepath.Join(tmpDir, "nonexistent.sock"))
		require.NoError(t, err)

		ctx := context.Background()
		_, err = client.call(ctx, "echo", []interface{}{})
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})

}

// TestHandleRequest_CancelledContext verifies that handleRequest returns
// a context error when the request context is already cancelled.
func TestHandleRequest_CancelledContext(t *testing.T) {
	c := &Client{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result := make(chan callResult, 1)
	req := callRequest{
		ctx:    ctx,
		method: "test",
		result: result,
	}

	c.handleRequest(req)

	res := <-result
	require.Error(t, res.err)
	assert.Equal(t, context.Canceled, res.err)
}

// TestHandleRequest_EncodeError verifies that handleRequest correctly handles
// an encoder write failure (broken connection).
func TestHandleRequest_EncodeError(t *testing.T) {
	server, client := net.Pipe()
	server.Close()

	c := &Client{
		conn:    client,
		encoder: json.NewEncoder(client),
		decoder: json.NewDecoder(client),
	}
	defer client.Close()

	ctx := context.Background()
	result := make(chan callResult, 1)
	req := callRequest{
		ctx:    ctx,
		method: "test",
		result: result,
	}

	c.handleRequest(req)

	res := <-result
	require.Error(t, res.err)
	assert.Contains(t, res.err.Error(), "failed to send request")
	assert.False(t, c.connected.Load())
}

// TestHandleRequest_SuccessResponse verifies handleRequest processes a valid
// JSON-RPC response correctly.
func TestHandleRequest_SuccessResponse(t *testing.T) {
	serverConn, clientConn := net.Pipe()

	c := &Client{
		conn:    clientConn,
		encoder: json.NewEncoder(clientConn),
		decoder: json.NewDecoder(clientConn),
	}

	// Start a goroutine to read the request and send a response
	done := make(chan struct{})
	go func() {
		defer close(done)
		decoder := json.NewDecoder(serverConn)
		encoder := json.NewEncoder(serverConn)

		var req JSONRPCRequest
		if err := decoder.Decode(&req); err != nil {
			return
		}

		resp := JSONRPCResponse{
			ID:     req.ID,
			Result: json.RawMessage(`["Open_vSwitch"]`),
		}
		encoder.Encode(resp)
	}()

	ctx := context.Background()
	result := make(chan callResult, 1)
	req := callRequest{
		ctx:    ctx,
		method: "list_dbs",
		result: result,
	}

	c.handleRequest(req)

	res := <-result
	require.NoError(t, res.err)
	assert.NotNil(t, res.response)
	<-done
	serverConn.Close()
	clientConn.Close()
}

// TestHandleRequest_ErrorResponse verifies handleRequest returns an error
// when the server sends a JSON-RPC error response.
func TestHandleRequest_ErrorResponse(t *testing.T) {
	serverConn, clientConn := net.Pipe()

	c := &Client{
		conn:    clientConn,
		encoder: json.NewEncoder(clientConn),
		decoder: json.NewDecoder(clientConn),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		decoder := json.NewDecoder(serverConn)
		encoder := json.NewEncoder(serverConn)

		var req JSONRPCRequest
		if err := decoder.Decode(&req); err != nil {
			return
		}

		resp := JSONRPCResponse{
			ID: req.ID,
			Error: &RPCError{
				Message: "table not found",
			},
		}
		encoder.Encode(resp)
	}()

	ctx := context.Background()
	result := make(chan callResult, 1)
	req := callRequest{
		ctx:    ctx,
		method: "transact",
		result: result,
	}

	c.handleRequest(req)

	res := <-result
	require.Error(t, res.err)
	assert.Contains(t, res.err.Error(), "OVSDB error")
	assert.Contains(t, res.err.Error(), "table not found")
	<-done
	serverConn.Close()
	clientConn.Close()
}

// TestHandleRequest_DecodeError verifies handleRequest handles a broken
// response (connection closed during read).
func TestHandleRequest_DecodeError(t *testing.T) {
	serverConn, clientConn := net.Pipe()

	c := &Client{
		conn:    clientConn,
		encoder: json.NewEncoder(clientConn),
		decoder: json.NewDecoder(clientConn),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		decoder := json.NewDecoder(serverConn)

		var req JSONRPCRequest
		if err := decoder.Decode(&req); err != nil {
			return
		}

		// Close without sending a valid response
		serverConn.Close()
	}()

	ctx := context.Background()
	result := make(chan callResult, 1)
	req := callRequest{
		ctx:    ctx,
		method: "echo",
		result: result,
	}

	c.handleRequest(req)

	res := <-result
	require.Error(t, res.err)
	assert.Error(t, res.err)
	<-done
	clientConn.Close()
}

// TestHandleRequest_WithDeadline verifies handleRequest sets and clears
// read deadlines when the context has a deadline.
func TestHandleRequest_WithDeadline(t *testing.T) {
	serverConn, clientConn := net.Pipe()

	c := &Client{
		conn:    clientConn,
		encoder: json.NewEncoder(clientConn),
		decoder: json.NewDecoder(clientConn),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		decoder := json.NewDecoder(serverConn)
		encoder := json.NewEncoder(serverConn)

		var req JSONRPCRequest
		if err := decoder.Decode(&req); err != nil {
			return
		}

		resp := JSONRPCResponse{
			ID:     req.ID,
			Result: json.RawMessage(`["ok"]`),
		}
		encoder.Encode(resp)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result := make(chan callResult, 1)
	req := callRequest{
		ctx:    ctx,
		method: "echo",
		result: result,
	}

	c.handleRequest(req)

	res := <-result
	require.NoError(t, res.err)
	assert.NotNil(t, res.response)
	<-done
	serverConn.Close()
	clientConn.Close()
}

// TestCallErrorHandling tests error paths in call method
func TestCallErrorHandling(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("call with invalid method", func(t *testing.T) {
		// Try to call with parameters that will fail
		_, err := client.call(ctx, "invalid_method", []interface{}{})
		// Error is expected
		assert.Error(t, err)
	})
}
