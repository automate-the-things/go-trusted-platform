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
	"errors"
	"testing"

	"google.golang.org/grpc"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// syncReplyClient answers Sync with a fixed reply; no other call is expected.
type syncReplyClient struct {
	platformv1.TenantServiceClient
	resp *platformv1.SyncTenantsResponse
	err  error
}

func (c *syncReplyClient) Sync(context.Context, *platformv1.SyncTenantsRequest, ...grpc.CallOption) (*platformv1.SyncTenantsResponse, error) {
	return c.resp, c.err
}

// TestClientSync_Reply: only a reply that reports a failure, or a failed call,
// is an error, and the error carries the server's message.
func TestClientSync_Reply(t *testing.T) {
	errCall := errors.New("connection refused")
	tests := []struct {
		name  string
		resp  *platformv1.SyncTenantsResponse
		err   error
		cause string // empty when Sync must succeed
	}{
		{name: "success", resp: &platformv1.SyncTenantsResponse{Status: &platformv1.Status{Success: true}}},
		{name: "no status", resp: &platformv1.SyncTenantsResponse{}},
		{
			name:  "refused with a message",
			resp:  &platformv1.SyncTenantsResponse{Status: &platformv1.Status{Message: "usage of acme"}},
			cause: "usage of acme",
		},
		{
			name:  "refused without a message",
			resp:  &platformv1.SyncTenantsResponse{Status: &platformv1.Status{}},
			cause: "the server did not report success",
		},
		{name: "failed call", err: errCall, cause: errCall.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := NewClientFromGRPC(&syncReplyClient{resp: tt.resp, err: tt.err}).Sync(context.Background())
			if tt.cause == "" {
				if err != nil {
					t.Fatalf("Sync: %v", err)
				}
				return
			}
			var syncErr *ErrSyncTenantsFailed
			if !errors.As(err, &syncErr) {
				t.Fatalf("err = %T %v, want *ErrSyncTenantsFailed", err, err)
			}
			if got := syncErr.Cause.Error(); got != tt.cause {
				t.Errorf("cause = %q, want %q", got, tt.cause)
			}
		})
	}
}
