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

//go:build integration

package compute_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// overQuotaCPUs is more vCPUs than any tenant of the harness daemon may use.
const overQuotaCPUs = 1024

// quotaExceededClasses maps each adapter to the error class CreateVM answers a
// VM over its tenant's quota with. gRPC, Unix, QUIC and MCP carry the
// ResourceExhausted code, REST answers 429 and the CLI exits non-zero with the
// gRPC code in its output.
var quotaExceededClasses = map[string]errorClass{
	"gRPC": isResourceExhausted,
	"Unix": isResourceExhausted,
	"QUIC": isResourceExhausted,
	"MCP":  isResourceExhausted,
	"REST": func(err error) bool {
		var restErr ErrRESTRequestFailed
		return errors.As(err, &restErr) && restErr.StatusCode == http.StatusTooManyRequests
	},
	"CLI": func(err error) bool {
		var cliErr ErrCLIExecution
		return errors.As(err, &cliErr) && strings.Contains(cliErr.Output, "code = "+codes.ResourceExhausted.String())
	},
}

func isResourceExhausted(err error) bool {
	return status.Code(err) == codes.ResourceExhausted
}

// TestVMCreate_CLI_QuotaExceeded asks platformctl for a VM over the tenant's
// quota: the command fails with the quota's error class and leaves no VM.
func TestVMCreate_CLI_QuotaExceeded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)

	checkVMCreateQuotaExceeded(t, ctx, NewCLIAdapter(), quotaFixture(t, ctx))
}

// TestVMCreate_EveryTransport_QuotaExceeded asks for a VM over the tenant's
// quota on every API transport: each answers its own form of one error class,
// and no VM is left.
func TestVMCreate_EveryTransport_QuotaExceeded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	fixture := quotaFixture(t, ctx)
	for _, adapter := range []ComputeCommands{
		NewRESTAdapter(),
		NewGRPCAdapter(),
		NewQUICAdapter(),
		NewMCPAdapter(),
		NewUnixAdapter(),
	} {
		t.Run(adapter.Name(), func(t *testing.T) {
			checkVMCreateQuotaExceeded(t, ctx, adapter, fixture)
		})
	}
}

// quotaFixture returns the client that reads which VMs exist.
func quotaFixture(t *testing.T, ctx context.Context) *GRPCAdapter {
	t.Helper()

	fixture := NewGRPCAdapter()
	if err := fixture.Setup(ctx); err != nil {
		t.Fatalf("gRPC fixture setup failed: %v", err)
	}
	t.Cleanup(func() {
		if err := fixture.Teardown(context.Background()); err != nil {
			t.Logf("Warning: fixture teardown failed: %v", err)
		}
	})
	return fixture
}

func checkVMCreateQuotaExceeded(t *testing.T, ctx context.Context, adapter ComputeCommands, fixture *GRPCAdapter) {
	t.Helper()

	isExceeded, ok := quotaExceededClasses[adapter.Name()]
	if !ok {
		t.Fatalf("no quota-exceeded error class for adapter %s", adapter.Name())
	}
	helpers.NewAdapterGate(t, "compute quota", adapter.Name()).RequireSetup(t, adapter.Name(), adapter.Setup(ctx))
	t.Cleanup(func() {
		if err := adapter.Teardown(context.Background()); err != nil {
			t.Logf("Warning: teardown failed: %v", err)
		}
	})

	vmName := generateTestVMName("quota-" + uuid.New().String()[:8])
	created, err := adapter.CreateVM(ctx, CreateVMOptions{
		Name:       vmName,
		CPUs:       overQuotaCPUs,
		MemoryMB:   256,
		DiskSizeGB: 1,
		Firmware:   "uefi",
	})
	if err == nil {
		if _, err := fixture.DeleteVM(ctx, DeleteVMOptions{VMID: created.VMID, DeleteDisks: true}); err != nil {
			t.Logf("Warning: VM %s was not removed: %v", created.VMID, err)
		}
		t.Fatalf("CreateVM with %d vCPUs over %s succeeded, want a quota refusal", overQuotaCPUs, adapter.Name())
	}
	if !isExceeded(err) {
		t.Errorf("CreateVM with %d vCPUs over %s: got %v, want the transport's quota-exceeded class", overQuotaCPUs, adapter.Name(), err)
	}

	list, err := fixture.ListVMs(ctx, ListVMsOptions{})
	if err != nil {
		t.Fatalf("fixture ListVMs failed: %v", err)
	}
	for _, vm := range list.VMs {
		if vm.Name == vmName {
			t.Errorf("refused CreateVM over %s left VM %s (%s) behind", adapter.Name(), vm.Name, vm.VMID)
		}
	}
}
