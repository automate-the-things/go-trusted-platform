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

package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

// slowDiscoveryTimeout is the client's timeout in the discovery window tests.
const slowDiscoveryTimeout = 100 * time.Millisecond

// slowDiscoveryAdapter returns an adapter with slowDiscoveryTimeout and no
// retries against a server that answers a tool call after delay, or gives up
// when the client does.
func slowDiscoveryAdapter(t *testing.T, delay time.Duration) *Adapter {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req mcpwire.JSONRPCRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		result, err := mcpwire.NewCallToolResult(map[string]interface{}{"macs": []string{"00:25:90:aa:bb:01"}})
		if err != nil {
			t.Errorf("NewCallToolResult: %v", err)
			return
		}
		_ = json.NewEncoder(w).Encode(mcpwire.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: result})
	}))
	t.Cleanup(server.Close)

	config := mcpwire.DefaultClientConfig(server.URL)
	config.Timeout = slowDiscoveryTimeout
	config.MaxRetries = 0
	client, err := mcpwire.NewClient(config)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	a := &Adapter{client: client, address: server.URL, timeout: slowDiscoveryTimeout}
	a.connected.Store(true)
	t.Cleanup(func() { _ = a.Close() })
	return a
}

// A discovery that answers after the client's timeout still arrives.
func TestBMCDiscoverMACs_ReplySlowerThanTheTimeoutArrives(t *testing.T) {
	a := slowDiscoveryAdapter(t, 4*slowDiscoveryTimeout)

	resp := &platformv1.BMCDiscoverMACsResponse{}
	if err := a.Connection().Invoke(context.Background(), platformv1.BMCService_DiscoverMACs_FullMethodName,
		&platformv1.BMCDiscoverMACsRequest{ProfileId: 42}, resp); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if got := resp.GetMacs(); len(got) != 1 || got[0] != "00:25:90:aa:bb:01" {
		t.Errorf("macs = %v, want [00:25:90:aa:bb:01]", got)
	}
}

// The caller's own deadline ends a discovery before its window does.
func TestBMCDiscoverMACs_CallerDeadlineEndsTheCall(t *testing.T) {
	a := slowDiscoveryAdapter(t, time.Minute)
	// Longer than the client's timeout, so only the caller's deadline can
	// end the call at this point.
	const deadline = 3 * slowDiscoveryTimeout
	// Read before the context is made: the deadline counts from there, so a
	// pause after it cannot make the call look shorter than the deadline.
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()

	err := a.Connection().Invoke(ctx, platformv1.BMCService_DiscoverMACs_FullMethodName,
		&platformv1.BMCDiscoverMACsRequest{ProfileId: 42}, &platformv1.BMCDiscoverMACsResponse{})
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
		t.Fatalf("Invoke error = %v, want a timeout", err)
	}
	if elapsed < deadline || elapsed > 30*time.Second {
		t.Errorf("the call ended after %v, want at the caller's deadline of %v", elapsed, deadline)
	}
}

// A request of another type keeps the client's timeout.
func TestDiscoverMACsReplyWindow_OtherRequestHasNone(t *testing.T) {
	if got := replyWindow(platformv1.BMCService_DiscoverMACs_FullMethodName, &platformv1.BMCPowerStatusRequest{}); got != 0 {
		t.Errorf("replyWindow() = %v, want 0", got)
	}
}
