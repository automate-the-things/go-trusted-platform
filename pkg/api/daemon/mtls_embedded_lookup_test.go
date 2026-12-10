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

package daemon

import (
	"context"
	"errors"
	"fmt"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	quicbaaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	sdkembedded "github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
)

func (f *mtlsFakeUsers) List(ctx context.Context, tenantID string, req *sdkiam.ListUsersRequest) (*sdkiam.ListUsersResponse, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	resp := &sdkiam.ListUsersResponse{}
	for _, u := range f.byUsername {
		resp.Users = append(resp.Users, *u)
	}
	return resp, nil
}

// mtlsEmbeddedFakeUsers serves User/List but answers User/FindByUsername
// with the embedded transport's unknown-method error.
type mtlsEmbeddedFakeUsers struct {
	mtlsFakeUsers
}

func (f *mtlsEmbeddedFakeUsers) FindByUsername(ctx context.Context, tenantID, username string) (*sdkiam.User, error) {
	f.calls++
	return nil, sdkembedded.NewUnknownMethodError("quicbaas.IAM.User", "FindByUsername")
}

func TestResolveMTLSPrincipalEmbeddedFallsBackToList(t *testing.T) {
	identity := &auth.Identity{ID: "alice", TenantID: "t1"}
	users := &mtlsEmbeddedFakeUsers{mtlsFakeUsers{byUsername: map[string]*sdkiam.User{
		"bob":   {ID: "u-bob", TenantID: "t1", Username: "bob"},
		"alice": {ID: "u-alice", TenantID: "t1", Username: "alice", Roles: []string{"r1"}},
	}}}
	p, err := resolveMTLSPrincipal(context.Background(), users, identity)
	if err != nil {
		t.Fatalf("resolveMTLSPrincipal: %v", err)
	}
	if p.Subject != "u-alice" || p.TenantID != "t1" || len(p.Roles) != 1 || p.Roles[0] != "r1" {
		t.Fatalf("principal = %+v, want u-alice in t1 with role r1", p)
	}

	var nf ErrMTLSUserNotFound
	_, err = resolveMTLSPrincipal(context.Background(), users, &auth.Identity{ID: "carol", TenantID: "t1"})
	if !errors.As(err, &nf) {
		t.Fatalf("unknown username: err = %v, want ErrMTLSUserNotFound", err)
	}

	users.err = errors.New("list down")
	if _, err := resolveMTLSPrincipal(context.Background(), users, identity); err == nil || errors.As(err, &nf) {
		t.Fatalf("list failure: err = %v, want the list error", err)
	}
}

func TestIsUnimplementedLookup(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("boom"), false},
		{quicbaaserrors.NewNotFound("x", "y"), false},
		{fmt.Errorf("wrap: %w", sdkembedded.NewUnknownMethodError("s", "m")), true},
		{status.Error(codes.Unimplemented, "nope"), true},
	}
	for _, c := range cases {
		if got := isUnimplementedLookup(c.err); got != c.want {
			t.Errorf("isUnimplementedLookup(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
