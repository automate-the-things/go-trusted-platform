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
	"strings"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	quicbaaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	sdkembedded "github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
)

// mtlsUnimplementedUsers is an SDK user client whose transport serves
// neither User/GetByEmail nor User/FindByUsername.
type mtlsUnimplementedUsers struct {
	calls int
}

func (f *mtlsUnimplementedUsers) GetByEmail(ctx context.Context, tenantID, email string) (*sdkiam.User, error) {
	f.calls++
	return nil, sdkembedded.NewUnknownMethodError("quicbaas.IAM.User", "GetByEmail")
}

func (f *mtlsUnimplementedUsers) FindByUsername(ctx context.Context, tenantID, username string) (*sdkiam.User, error) {
	f.calls++
	return nil, status.Error(codes.Unimplemented, "unknown method FindByUsername")
}

// An SDK transport that does not serve the lookup fails it with an error
// naming the go-quicbaas SDK dependency; there is no User/List fallback.
func TestResolveMTLSPrincipalUnimplementedLookupNamesSDK(t *testing.T) {
	cases := map[string]struct {
		identity *auth.Identity
		method   string
	}{
		"username lookup": {&auth.Identity{ID: "alice", TenantID: "t1"}, "User/FindByUsername"},
		"email lookup":    {&auth.Identity{ID: "alice", TenantID: "t1", Email: "a@x"}, "User/GetByEmail"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			users := &mtlsUnimplementedUsers{}
			_, err := resolveMTLSPrincipal(context.Background(), users, c.identity)
			if err == nil {
				t.Fatal("resolveMTLSPrincipal succeeded, want the SDK dependency error")
			}
			var nf ErrMTLSUserNotFound
			if errors.As(err, &nf) {
				t.Fatalf("err = %v, want a lookup failure, not ErrMTLSUserNotFound", err)
			}
			for _, want := range []string{"go-quicbaas SDK", c.method} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %q", err, want)
				}
			}
			if users.calls != 1 {
				t.Errorf("lookup calls = %d, want 1 (no fallback)", users.calls)
			}
		})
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
