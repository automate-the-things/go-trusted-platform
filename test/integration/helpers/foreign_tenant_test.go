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

//go:build integration

package helpers

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// fakeTenantCreator answers CreateTenant with err and records the requests.
type fakeTenantCreator struct {
	err      error
	requests []*pb.CreateIAMTenantRequest
}

func (f *fakeTenantCreator) CreateTenant(_ context.Context, in *pb.CreateIAMTenantRequest, _ ...grpc.CallOption) (*pb.IAMTenantResponse, error) {
	f.requests = append(f.requests, in)
	if f.err != nil {
		return nil, f.err
	}
	return &pb.IAMTenantResponse{}, nil
}

func TestEnsureForeignTenant(t *testing.T) {
	deleted := status.Error(codes.Internal, "tenant: id "+ForeignTenantID+" was deleted and cannot be reused")
	refused := status.Error(codes.PermissionDenied, "caller may not create a tenant")

	for name, tc := range map[string]struct {
		answer, want error
	}{
		"Created":      {nil, nil},
		"AlreadyThere": {status.Error(codes.AlreadyExists, "tenant exists"), nil},
		"DeletedID":    {deleted, deleted},
		"Refused":      {refused, refused},
	} {
		t.Run(name, func(t *testing.T) {
			client := &fakeTenantCreator{err: tc.answer}

			if err := EnsureForeignTenant(context.Background(), client); !errors.Is(err, tc.want) {
				t.Fatalf("EnsureForeignTenant = %v, want %v", err, tc.want)
			}
			if len(client.requests) != 1 {
				t.Fatalf("CreateTenant was called %d times, want once", len(client.requests))
			}
			if got := client.requests[0]; got.GetId() != ForeignTenantID || got.GetName() != ForeignTenantID {
				t.Errorf("created tenant (%q, %q), want %q for both", got.GetId(), got.GetName(), ForeignTenantID)
			}
		})
	}
}
