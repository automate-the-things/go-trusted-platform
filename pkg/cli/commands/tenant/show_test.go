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
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/socktest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdktenant "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/tenant"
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

// TestTenantShow_PrintsVRF asserts tenant show prints the VRF's name and L3VNI
// in each output format, and none for a tenant without a VRF.
func TestTenantShow_PrintsVRF(t *testing.T) {
	show := func(t *testing.T, format cli.OutputFormat, vrf *platformv1.TenantVRF) string {
		t.Helper()
		srv, flags := startTenantServer(t)
		srv.tenants["t-acme"] = &platformv1.Tenant{Id: "t-acme", Name: "acme", Vrf: vrf}
		cmd := NewShowCommand(func() *cli.CommonFlags { return flags(format) })
		cmd.SetArgs([]string{"acme"})
		return stdoutOf(t, cmd.Execute)
	}
	vrf := &platformv1.TenantVRF{Name: "vrf-acme", L3Vni: 50001}

	t.Run("table", func(t *testing.T) {
		out := show(t, cli.OutputFormatTable, vrf)
		assert.Regexp(t, `(?m)^VRF:\s+vrf-acme\s*$`, out)
		assert.Regexp(t, `(?m)^L3VNI:\s+50001\s*$`, out)

		out = show(t, cli.OutputFormatTable, nil)
		assert.Regexp(t, `(?m)^VRF:\s+none\s*$`, out)
		assert.NotContains(t, out, "L3VNI")
	})

	for _, tt := range []struct {
		format    cli.OutputFormat
		unmarshal func([]byte, any) error
	}{
		{cli.OutputFormatJSON, json.Unmarshal},
		{cli.OutputFormatYAML, yaml.Unmarshal},
	} {
		t.Run(string(tt.format), func(t *testing.T) {
			var got TenantDetail
			require.NoError(t, tt.unmarshal([]byte(show(t, tt.format, vrf)), &got))
			assert.Equal(t, &VRFDetail{Name: "vrf-acme", L3VNI: 50001}, got.VRF)

			var fields map[string]any
			require.NoError(t, tt.unmarshal([]byte(show(t, tt.format, nil)), &fields))
			assert.Equal(t, "acme", fields["name"])
			assert.NotContains(t, fields, "vrf")
		})
	}
}

func TestToTenantDetail_FullTenant(t *testing.T) {
	now := time.Now()
	tenant := &sdktenant.Tenant{
		ID:          "t1",
		Name:        "test",
		DisplayName: "Test",
		State:       sdktenant.StateActive,
		Labels:      map[string]string{"env": "prod"},
		Annotations: map[string]string{"note": "test"},
		CreatedAt:   now,
		UpdatedAt:   now,
		ComputeQuota: &sdktenant.ComputeQuota{
			MaxVMs: 50, MaxContainers: 100, MaxVCPUs: 200, MaxMemoryMB: 4096,
		},
		NetworkQuota: &sdktenant.NetworkQuota{
			MaxBridges: 5, MaxPorts: 50, MaxBandwidthMbps: 1000,
		},
		StorageQuota: &sdktenant.StorageQuota{
			MaxVolumesGB: 500, MaxSnapshots: 25,
		},
	}

	detail := toTenantDetail(tenant)
	require.NotNil(t, detail)
	assert.Equal(t, "t1", detail.ID)
	assert.Equal(t, "test", detail.Name)
	assert.Equal(t, "Test", detail.DisplayName)

	require.NotNil(t, detail.Quotas)
	require.NotNil(t, detail.Quotas.Compute)
	assert.Equal(t, int64(50), detail.Quotas.Compute.MaxVMs)
	require.NotNil(t, detail.Quotas.Network)
	assert.Equal(t, int64(5), detail.Quotas.Network.MaxBridges)
	require.NotNil(t, detail.Quotas.Storage)
	assert.Equal(t, int64(500), detail.Quotas.Storage.MaxVolumesGB)
}

func TestNewShowCommand_Structure(t *testing.T) {
	cmd := NewShowCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
	assert.Contains(t, cmd.Use, "show")
	assert.NotNil(t, cmd.RunE)
	assert.NotEmpty(t, cmd.Long)
}

func TestToTenantDetail_Minimal(t *testing.T) {
	tenant := &sdktenant.Tenant{
		ID:    "t2",
		Name:  "minimal",
		State: sdktenant.StateActive,
	}

	detail := toTenantDetail(tenant)
	require.NotNil(t, detail)
	require.NotNil(t, detail.Quotas)
	require.NotNil(t, detail.Quotas.Compute)
	assert.Equal(t, int64(0), detail.Quotas.Compute.MaxVMs)
}
