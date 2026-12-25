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

package main

import (
	"context"
	"io"
	"log/slog"
	"testing"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

// quotasServer records the UpdateQuotas request it is given.
type quotasServer struct {
	platformv1.UnimplementedTenantServiceServer
	req *platformv1.UpdateQuotasRequest
}

func (s *quotasServer) UpdateQuotas(_ context.Context, req *platformv1.UpdateQuotasRequest) (*platformv1.UpdateQuotasResponse, error) {
	s.req = req
	return &platformv1.UpdateQuotasResponse{}, nil
}

// tenantBindingOver returns a TenantBinding whose client reaches server
// through the SDK's embedded transport.
func tenantBindingOver(t *testing.T, server platformv1.TenantServiceServer) *TenantBinding {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolEmbedded),
		platform.WithEmbeddedServices(&embedded.ServiceRegistry{
			Daemon: platformv1.UnimplementedPlatformDaemonServer{},
			Tenant: server,
		}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := cl.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	conn.SetClient(&cl)
	return NewTenantBinding(logger, conn)
}

// UpdateQuotas sends the quotas of the body, not only the tenant's ID.
func TestTenantBinding_UpdateQuotasSendsTheQuotas(t *testing.T) {
	server := &quotasServer{}
	binding := tenantBindingOver(t, server)

	if _, err := binding.UpdateQuotas(map[string]interface{}{
		"tenant_id": "t1",
		"compute":   map[string]interface{}{"max_vms": 7, "max_vcpus": 16},
	}); err != nil {
		t.Fatalf("UpdateQuotas: %v", err)
	}
	if server.req.GetTenantId() != "t1" {
		t.Errorf("tenant_id = %q, want t1", server.req.GetTenantId())
	}
	if got := server.req.GetCompute(); got.GetMaxVms() != 7 || got.GetMaxVcpus() != 16 {
		t.Errorf("compute = %v, want max_vms 7 and max_vcpus 16", got)
	}
}

// A misspelt quota is refused and nothing is sent.
func TestTenantBinding_UpdateQuotasRefusesAnUnknownField(t *testing.T) {
	server := &quotasServer{}
	binding := tenantBindingOver(t, server)

	if _, err := binding.UpdateQuotas(map[string]interface{}{
		"tenant_id": "t1",
		"compute":   map[string]interface{}{"max_vm": 7},
	}); err == nil {
		t.Error("UpdateQuotas accepted an unknown field")
	}
	if server.req != nil {
		t.Errorf("request sent: %v", server.req)
	}
}
