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
	"errors"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdktenant "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/tenant"
)

// createServer records the CreateTenant request it is given.
type createServer struct {
	platformv1.UnimplementedTenantServiceServer
	req *platformv1.CreateTenantRequest
}

func (s *createServer) CreateTenant(_ context.Context, req *platformv1.CreateTenantRequest) (*platformv1.CreateTenantResponse, error) {
	s.req = req
	return &platformv1.CreateTenantResponse{}, nil
}

func TestTenantBinding_CreateTenantSendsTheIsolationClass(t *testing.T) {
	for word, want := range map[string]platformv1.TenantIsolationClass{
		"":                  platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED,
		"shared-network":    platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK,
		"dedicated-cluster": platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER,
	} {
		server := &createServer{}
		if _, err := tenantBindingOver(t, server).CreateTenant("acme", "Acme", word); err != nil {
			t.Fatalf("%q: %v", word, err)
		}
		if got := server.req.GetIsolationClass(); got != want {
			t.Errorf("%q: class = %v, want %v", word, got, want)
		}
	}
}

// A word that names no class is refused and nothing is sent.
func TestTenantBinding_CreateTenantRefusesAnUnknownIsolationClass(t *testing.T) {
	server := &createServer{}
	_, err := tenantBindingOver(t, server).CreateTenant("acme", "Acme", "shared")

	var unknown sdktenant.ErrUnknownIsolationClass
	if !errors.As(err, &unknown) {
		t.Errorf("err = %v, want ErrUnknownIsolationClass", err)
	}
	if server.req != nil {
		t.Errorf("request sent: %v", server.req)
	}
}
