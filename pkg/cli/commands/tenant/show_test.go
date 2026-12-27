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
	"errors"
	"io"
	"net"
	"os"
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

// startShowServer serves a TenantService whose GetTenantByName answers with
// lookupFail (when set) and returns flags that dial it.
func startShowServer(t *testing.T, lookupFail error) *cli.CommonFlags {
	t.Helper()
	sock := filepath.Join(socktest.Dir(t), "platformd.sock")
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)
	srv := &inviteOwnerServer{
		inProcTenantServer: &inProcTenantServer{tenants: map[string]*platformv1.Tenant{
			"t-acme": {Id: "t-acme", Name: "acme"},
		}},
		lookupFail: lookupFail,
	}
	gs := grpc.NewServer()
	platformv1.RegisterTenantServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	return &cli.CommonFlags{
		OutputFormat: cli.OutputFormatJSON,
		NoColor:      true,
		GetContext: func() (*cli.Context, error) {
			return &cli.Context{Name: "test", Type: cli.ContextTypeLocal, Local: &cli.LocalContext{SocketPath: sock}}, nil
		},
	}
}

// TestRunTenantShow_NotFound asserts a NotFound lookup answer is reported as
// an unknown tenant.
func TestRunTenantShow_NotFound(t *testing.T) {
	err := runTenantShow(startShowServer(t, nil), "nope")
	var nf ErrTenantNotFound
	require.True(t, errors.As(err, &nf), "got %v", err)
}

// TestRunTenantShow_LookupFailureNotNotFound asserts a lookup that fails with
// anything but NotFound is reported as a failed operation carrying the cause.
func TestRunTenantShow_LookupFailureNotNotFound(t *testing.T) {
	err := runTenantShow(startShowServer(t, status.Error(codes.PermissionDenied, "denied")), "acme")
	require.Error(t, err)
	var nf ErrTenantNotFound
	assert.False(t, errors.As(err, &nf), "a non-NotFound lookup error is not an unknown tenant: %v", err)
	var opErr ErrOperationFailed
	require.True(t, errors.As(err, &opErr), "got %v", err)
	assert.Equal(t, "show", opErr.Operation)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

// isolationClassCases are the classes a tenant can show and the word the CLI
// prints for each.
var isolationClassCases = []struct {
	name  string
	class platformv1.TenantIsolationClass
	want  string
}{
	{"shared-network", platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK, "shared-network"},
	{"dedicated-cluster", platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER, "dedicated-cluster"},
	{"no class", platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED, "none"},
}

// stdoutOf returns what run writes to standard output, where the commands
// print. The output must fit the pipe's buffer.
func stdoutOf(t *testing.T, run func() error) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = r.Close() }()
	saved := os.Stdout
	os.Stdout = w
	runErr := func() error {
		defer func() { os.Stdout = saved }()
		return run()
	}()
	require.NoError(t, w.Close())
	require.NoError(t, runErr)
	out, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(out)
}

// TestShowCommand_PrintsIsolationClass asserts tenant show prints the class
// the server answers with.
func TestShowCommand_PrintsIsolationClass(t *testing.T) {
	for _, tt := range isolationClassCases {
		t.Run(tt.name, func(t *testing.T) {
			srv, flags := startTenantServer(t)
			srv.tenants["t-acme"] = &platformv1.Tenant{Id: "t-acme", Name: "acme", IsolationClass: tt.class}

			cmd := NewShowCommand(func() *cli.CommonFlags { return flags(cli.OutputFormatTable) })
			cmd.SetArgs([]string{"acme"})
			assert.Regexp(t, `(?m)^Isolation Class:\s+`+tt.want+`\s*$`, stdoutOf(t, cmd.Execute))
		})
	}
}
