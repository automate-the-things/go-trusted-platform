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

package tenant

import (
	"context"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// createClient answers creations as a server does. readsClass is false for a
// server of a version before the isolation class, which ignores it.
type createClient struct {
	platformv1.TenantServiceClient
	readsClass bool
	err        error
	asked      int
	created    []*platformv1.CreateTenantRequest
}

func (c *createClient) CreateTenant(_ context.Context, req *platformv1.CreateTenantRequest, _ ...grpc.CallOption) (*platformv1.CreateTenantResponse, error) {
	c.asked++
	if c.err != nil {
		return nil, c.err
	}
	if _, known := platformv1.TenantIsolationClass_name[int32(req.GetIsolationClass())]; c.readsClass && !known {
		return nil, status.Error(codes.InvalidArgument, `invalid tenant isolation class: "-1"`)
	}
	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "name is required")
	}
	c.created = append(c.created, req)
	return &platformv1.CreateTenantResponse{Tenant: &platformv1.Tenant{Id: "t-1", Name: req.GetName()}}, nil
}

// TestCreate_OlderServerCreatesNoClassedTenant checks that a class is never
// asked of a server that only understands the previous request.
func TestCreate_OlderServerCreatesNoClassedTenant(t *testing.T) {
	for _, class := range []IsolationClass{IsolationClassSharedNetwork, IsolationClassDedicatedCluster} {
		t.Run(string(class), func(t *testing.T) {
			server := &createClient{}
			_, err := NewClientFromGRPC(server).CreateDomain(context.Background(), &CreateParams{Name: "acme", IsolationClass: class})
			if status.Code(err) != codes.FailedPrecondition {
				t.Errorf("err = %v, want FailedPrecondition", err)
			}
			if len(server.created) != 0 {
				t.Errorf("the server created %v", server.created)
			}
		})
	}
}

// TestCreate_ServerThatReadsTheClass checks that the class reaches a server
// that reads it, in one creation.
func TestCreate_ServerThatReadsTheClass(t *testing.T) {
	server := &createClient{readsClass: true}
	_, err := NewClientFromGRPC(server).CreateDomain(context.Background(),
		&CreateParams{Name: "acme", IsolationClass: IsolationClassDedicatedCluster})
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	if len(server.created) != 1 || server.created[0].GetName() != "acme" ||
		server.created[0].GetIsolationClass() != platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER {
		t.Errorf("created = %v, want acme with dedicated-cluster", server.created)
	}
}

// TestCreate_NoClassAsksNothingFirst checks that a creation without a class is
// one call, on a server of any version.
func TestCreate_NoClassAsksNothingFirst(t *testing.T) {
	server := &createClient{}
	if _, err := NewClientFromGRPC(server).CreateDomain(context.Background(), &CreateParams{Name: "acme"}); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	if server.asked != 1 || len(server.created) != 1 {
		t.Errorf("asked %d times, created %d, want one of each", server.asked, len(server.created))
	}
}

// TestCreate_KeepsTheErrorOfTheQuestion checks that a failure to ask keeps its
// status and creates nothing.
func TestCreate_KeepsTheErrorOfTheQuestion(t *testing.T) {
	server := &createClient{err: status.Error(codes.PermissionDenied, "not the operator")}
	_, err := NewClientFromGRPC(server).CreateDomain(context.Background(),
		&CreateParams{Name: "acme", IsolationClass: IsolationClassSharedNetwork})
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("err = %v, want PermissionDenied", err)
	}
	if server.asked != 1 {
		t.Errorf("asked %d times, want 1", server.asked)
	}
}
