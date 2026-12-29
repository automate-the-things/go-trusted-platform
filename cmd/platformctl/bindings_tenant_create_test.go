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
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// createServer records the CreateTenant request it is given. It reads the
// isolation class, so it refuses a number that names none.
type createServer struct {
	platformv1.UnimplementedTenantServiceServer
	req *platformv1.CreateTenantRequest
}

func (s *createServer) CreateTenant(_ context.Context, req *platformv1.CreateTenantRequest) (*platformv1.CreateTenantResponse, error) {
	if _, known := platformv1.TenantIsolationClass_name[int32(req.GetIsolationClass())]; !known {
		return nil, status.Error(codes.InvalidArgument, "invalid tenant isolation class")
	}
	s.req = req
	return &platformv1.CreateTenantResponse{Tenant: &platformv1.Tenant{Id: "t-1", Name: req.GetName()}}, nil
}

// olderCreateServer knows no isolation class and ignores the field.
type olderCreateServer struct {
	platformv1.UnimplementedTenantServiceServer
	created int
}

func (s *olderCreateServer) CreateTenant(_ context.Context, req *platformv1.CreateTenantRequest) (*platformv1.CreateTenantResponse, error) {
	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "name is required")
	}
	s.created++
	return &platformv1.CreateTenantResponse{Tenant: &platformv1.Tenant{Id: "t-1"}}, nil
}

// requireCreated fails the test unless reply holds the created tenant.
func requireCreated(t *testing.T, reply map[string]interface{}) {
	t.Helper()
	created, _ := reply["tenant"].(map[string]interface{})
	if created["id"] != "t-1" || created["name"] != "acme" {
		t.Errorf("reply = %v, want the created tenant", reply)
	}
}

// TestTenantBinding_CreateTenantTakesTwoArguments keeps the call existing Wails
// callers make: a name and a display name, and no class.
func TestTenantBinding_CreateTenantTakesTwoArguments(t *testing.T) {
	server := &createServer{}
	reply, err := tenantBindingOver(t, server).CreateTenant("acme", "Acme")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	requireCreated(t, reply)
	if server.req.GetName() != "acme" || server.req.GetDisplayName() != "Acme" ||
		server.req.GetIsolationClass() != platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED {
		t.Errorf("request = %v, want acme, Acme and no class", server.req)
	}
}

func TestTenantBinding_CreateTenantSendsTheIsolationClass(t *testing.T) {
	for word, want := range map[string]platformv1.TenantIsolationClass{
		"shared-network":    platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK,
		"dedicated-cluster": platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER,
	} {
		server := &createServer{}
		reply, err := tenantBindingOver(t, server).CreateTenantWithIsolationClass("acme", "Acme", word)
		if err != nil {
			t.Fatalf("%q: %v", word, err)
		}
		requireCreated(t, reply)
		if got := server.req.GetIsolationClass(); got != want {
			t.Errorf("%q: class = %v, want %v", word, got, want)
		}
		if server.req.GetDisplayName() != "Acme" {
			t.Errorf("%q: display name = %q, want Acme", word, server.req.GetDisplayName())
		}
	}
}

// A word that names no class is refused and nothing is sent.
func TestTenantBinding_CreateTenantRefusesAnUnknownIsolationClass(t *testing.T) {
	for _, word := range []string{"shared", ""} {
		server := &createServer{}
		_, err := tenantBindingOver(t, server).CreateTenantWithIsolationClass("acme", "Acme", word)
		if err == nil || !strings.Contains(err.Error(), "invalid tenant isolation class") {
			t.Errorf("%q: err = %v, want the refusal of the class", word, err)
		}
		if server.req != nil {
			t.Errorf("%q: request sent: %v", word, server.req)
		}
	}
}

// A server that does not know the classes is not asked to create the tenant.
func TestTenantBinding_ClassNotSentToAnOlderServer(t *testing.T) {
	server := &olderCreateServer{}
	_, err := tenantBindingOver(t, server).CreateTenantWithIsolationClass("acme", "Acme", "dedicated-cluster")
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("err = %v, want FailedPrecondition", err)
	}
	if server.created != 0 {
		t.Errorf("the server created %d tenants", server.created)
	}
}
