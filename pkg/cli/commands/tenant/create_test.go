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
	"net"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/socktest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// classServer refuses every class, as a deployment that gives none, and keeps
// what each creation asked for.
type classServer struct {
	inProcTenantServer
	asked []platformv1.TenantIsolationClass
}

func (s *classServer) CreateTenant(ctx context.Context, r *platformv1.CreateTenantRequest) (*platformv1.CreateTenantResponse, error) {
	if _, known := platformv1.TenantIsolationClass_name[int32(r.GetIsolationClass())]; !known {
		return nil, status.Error(codes.InvalidArgument, "invalid tenant isolation class")
	}
	s.asked = append(s.asked, r.GetIsolationClass())
	if r.GetIsolationClass() != platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED {
		return nil, status.Error(codes.FailedPrecondition, "tenant isolation class not available in this deployment")
	}
	return s.inProcTenantServer.CreateTenant(ctx, r)
}

// createAgainst runs "tenant create" with args against srv.
func createAgainst(t *testing.T, srv *classServer, args ...string) error {
	t.Helper()
	sock := filepath.Join(socktest.Dir(t), "platformd.sock")
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)
	gs := grpc.NewServer()
	platformv1.RegisterTenantServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	cmd := NewCreateCommand(func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
			NoColor:      true,
			GetContext: func() (*cli.Context, error) {
				return &cli.Context{Name: "test", Type: cli.ContextTypeLocal, Local: &cli.LocalContext{SocketPath: sock}}, nil
			},
		}
	})
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs(args)
	return cmd.Execute()
}

func TestCreateCommand_IsolationClass(t *testing.T) {
	const (
		none      = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED
		shared    = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK
		dedicated = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER
	)
	for _, tt := range []struct {
		name  string
		args  []string
		asked platformv1.TenantIsolationClass
		code  codes.Code
	}{
		{"no flag asks for none", nil, none, codes.OK},
		{"shared-network", []string{"--isolation-class", "shared-network"}, shared, codes.FailedPrecondition},
		{"dedicated-cluster", []string{"--isolation-class", "dedicated-cluster"}, dedicated, codes.FailedPrecondition},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := &classServer{inProcTenantServer: inProcTenantServer{tenants: map[string]*platformv1.Tenant{}}}
			err := createAgainst(t, srv, append([]string{"--name", "acme"}, tt.args...)...)
			assert.Equal(t, tt.code, status.Code(err), "error: %v", err)
			assert.Equal(t, []platformv1.TenantIsolationClass{tt.asked}, srv.asked)
		})
	}
}

// TestCreateCommand_RefusesAnUnknownIsolationClass names the word in the error
// and creates nothing.
func TestCreateCommand_RefusesAnUnknownIsolationClass(t *testing.T) {
	srv := &classServer{inProcTenantServer: inProcTenantServer{tenants: map[string]*platformv1.Tenant{}}}
	err := createAgainst(t, srv, "--name", "acme", "--isolation-class", "shared")

	require.ErrorContains(t, err, `invalid tenant isolation class: "shared" (want shared-network or dedicated-cluster)`)
	assert.Empty(t, srv.asked)
	assert.Empty(t, srv.tenants)
}

// TestCreateCommand_IsolationClassHelp keeps both words in the help and gives
// the flag no default.
func TestCreateCommand_IsolationClassHelp(t *testing.T) {
	flag := NewCreateCommand(nil).Flags().Lookup("isolation-class")
	require.NotNil(t, flag)
	assert.Empty(t, flag.DefValue)
	assert.Contains(t, flag.Usage, "shared-network")
	assert.Contains(t, flag.Usage, "dedicated-cluster")
}
