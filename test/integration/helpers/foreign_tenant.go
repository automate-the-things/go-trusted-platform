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

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TenantCreator is the part of pb.PlatformIAMServiceClient that
// EnsureForeignTenant calls.
type TenantCreator interface {
	CreateTenant(ctx context.Context, in *pb.CreateIAMTenantRequest, opts ...grpc.CallOption) (*pb.IAMTenantResponse, error)
}

// EnsureForeignTenant creates the IAM tenant ForeignTenantID over operator, the
// local operator's client, and takes the one that is there. Every other answer
// is returned as it came.
//
// No test deletes this tenant. Its id is fixed, because the second harness
// credential names it, and the id of a deleted tenant cannot be used again: a
// delete would fail every later suite, and every later run, against the same
// daemon. A test deletes what it creates in the tenant and leaves the tenant.
func EnsureForeignTenant(ctx context.Context, operator TenantCreator) error {
	_, err := operator.CreateTenant(ctx, &pb.CreateIAMTenantRequest{
		Id: ForeignTenantID, Name: ForeignTenantID,
	})
	if status.Code(err) == codes.AlreadyExists {
		return nil
	}
	return err
}
