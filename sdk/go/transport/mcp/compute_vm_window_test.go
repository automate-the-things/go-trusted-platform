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

// vm_stop and vm_reboot wait for the daemon's reply window, not the client's
// 5-second default: a graceful stop answers only after the guest powers down.
func TestReplyWindowStopAndReboot(t *testing.T) {
	tests := []struct {
		name   string
		method string
		args   interface{}
		want   time.Duration
	}{
		{"graceful stop", platformv1.ComputeService_StopVM_FullMethodName, &platformv1.StopVMRequest{Id: "vm-1"}, time.Minute},
		{"stop with timeout", platformv1.ComputeService_StopVM_FullMethodName, &platformv1.StopVMRequest{Id: "vm-1", TimeoutSeconds: 120}, 150 * time.Second},
		{"forced stop", platformv1.ComputeService_StopVM_FullMethodName, &platformv1.StopVMRequest{Id: "vm-1", Force: true}, 30 * time.Second},
		{"graceful reboot", platformv1.ComputeService_RebootVM_FullMethodName, &platformv1.RebootVMRequest{Id: "vm-1"}, time.Minute},
		{"create", platformv1.ComputeService_CreateVM_FullMethodName, &platformv1.CreateVMRequest{}, 2 * time.Minute},
		{"start", platformv1.ComputeService_StartVM_FullMethodName, &platformv1.StartVMRequest{Id: "vm-1"}, 3 * time.Minute},
		{"forced reboot", platformv1.ComputeService_RebootVM_FullMethodName, &platformv1.RebootVMRequest{Id: "vm-1", Force: true}, 30 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := replyWindow(tt.method, tt.args); got != tt.want {
				t.Errorf("replyWindow() = %v, want %v", got, tt.want)
			}
		})
	}
}

// Every other method, and a request of the wrong type, keeps the client's
// timeout.
func TestReplyWindowFallsBackToClientTimeout(t *testing.T) {
	tests := []struct {
		name   string
		method string
		args   interface{}
	}{
		{"unmapped method", platformv1.ComputeService_GetVM_FullMethodName, &platformv1.GetVMRequest{Id: "vm-1"}},
		{"start with a stop request", platformv1.ComputeService_StartVM_FullMethodName, &platformv1.StopVMRequest{Id: "vm-1"}},
		{"stop with a reboot request", platformv1.ComputeService_StopVM_FullMethodName, &platformv1.RebootVMRequest{Id: "vm-1"}},
		{"create with a stop request", platformv1.ComputeService_CreateVM_FullMethodName, &platformv1.StopVMRequest{Id: "vm-1"}},
		{"reboot with no request", platformv1.ComputeService_RebootVM_FullMethodName, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := replyWindow(tt.method, tt.args); got != 0 {
				t.Errorf("replyWindow() = %v, want 0", got)
			}
		})
	}
}

// slowToolAdapter is an adapter with the given client timeout on a stand-in
// MCP server that answers every tool call with success and a VM once delay has
// passed.
func slowToolAdapter(t *testing.T, timeout, delay time.Duration) *Adapter {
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
		result, err := mcpwire.NewCallToolResult(map[string]interface{}{
			"status": map[string]interface{}{"success": true},
			"vm":     map[string]interface{}{"id": "vm-1"},
		})
		if err != nil {
			t.Errorf("NewCallToolResult: %v", err)
			return
		}
		if err := json.NewEncoder(w).Encode(mcpwire.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: result}); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))
	t.Cleanup(server.Close)

	config := mcpwire.DefaultClientConfig(server.URL)
	config.Timeout = timeout
	client, err := mcpwire.NewClient(config)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	adapter := &Adapter{client: client, address: server.URL, timeout: timeout}
	adapter.connected.Store(true)
	t.Cleanup(func() { _ = adapter.Close() })
	return adapter
}

// A create whose disk image takes longer to write than the client's timeout
// still returns the machine.
func TestCreateVMOutlastsClientTimeout(t *testing.T) {
	const timeout = 50 * time.Millisecond
	client := platformv1.NewComputeServiceClient(slowToolAdapter(t, timeout, 4*timeout).Connection())

	resp, err := client.CreateVM(context.Background(), &platformv1.CreateVMRequest{})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if got := resp.GetVm().GetId(); got != "vm-1" {
		t.Errorf("CreateVM returned VM %q, want vm-1", got)
	}
}

// A start whose monitor takes longer to answer than the client's timeout
// still returns the daemon's answer.
func TestStartVMOutlastsClientTimeout(t *testing.T) {
	const timeout = 50 * time.Millisecond
	client := platformv1.NewComputeServiceClient(slowToolAdapter(t, timeout, 4*timeout).Connection())

	resp, err := client.StartVM(context.Background(), &platformv1.StartVMRequest{Id: "vm-1"})
	if err != nil {
		t.Fatalf("StartVM: %v", err)
	}
	if !resp.GetStatus().GetSuccess() {
		t.Errorf("StartVM status = %v, want success", resp.GetStatus())
	}
}

// The start's window lengthens the client's timeout only: the caller's own
// deadline, shorter than the window, ends the call.
func TestStartVMEndsAtCallerDeadline(t *testing.T) {
	client := platformv1.NewComputeServiceClient(slowToolAdapter(t, 50*time.Millisecond, time.Minute).Connection())
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()

	_, err := client.StartVM(ctx, &platformv1.StartVMRequest{Id: "vm-1"})
	if err == nil {
		t.Fatal("StartVM succeeded, want the caller's deadline to end it")
	}
	if ctx.Err() == nil {
		t.Fatalf("StartVM ended before the caller's deadline: %v", err)
	}
	if !strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
		t.Errorf("StartVM error = %v, want %v", err, context.DeadlineExceeded)
	}
}

// A method without a reply window ends at the client's timeout.
func TestGetVMEndsAtClientTimeout(t *testing.T) {
	client := platformv1.NewComputeServiceClient(slowToolAdapter(t, 50*time.Millisecond, time.Minute).Connection())

	_, err := client.GetVM(context.Background(), &platformv1.GetVMRequest{Id: "vm-1"})
	if err == nil || !strings.Contains(err.Error(), "Client.Timeout exceeded") {
		t.Fatalf("GetVM error = %v, want the client's timeout", err)
	}
}

// The create's window lengthens the client's timeout only: the caller's own
// deadline, shorter than the window, ends the call.
func TestCreateVMEndsAtCallerDeadline(t *testing.T) {
	client := platformv1.NewComputeServiceClient(slowToolAdapter(t, 50*time.Millisecond, time.Minute).Connection())
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()

	_, err := client.CreateVM(ctx, &platformv1.CreateVMRequest{})
	if err == nil {
		t.Fatal("CreateVM succeeded, want the caller's deadline to end it")
	}
	if ctx.Err() == nil {
		t.Fatalf("CreateVM ended before the caller's deadline: %v", err)
	}
	if !strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
		t.Errorf("CreateVM error = %v, want %v", err, context.DeadlineExceeded)
	}
}
