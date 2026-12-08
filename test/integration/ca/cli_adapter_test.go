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

package ca

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// TestCreateTestConfigPointsQuicBaaSAtPlatformd pins the context the CA
// suite's platformctl runs under: the quicbaas client the kms verbs open
// must dial platformd's gRPC listener, which serves quicbaas.kms.v1, over
// the harness TLS, and not the /run/quicbaas.sock default nothing in the
// devcontainer serves.
func TestCreateTestConfigPointsQuicBaaSAtPlatformd(t *testing.T) {
	t.Setenv(helpers.EnvCACert, "/certs/ca.crt")
	adapter := &CLIAdapter{socketPath: "/run/platformd-it.sock", grpcEndpoint: "127.0.0.1:10443"}
	require.NoError(t, adapter.createTestConfig())
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(adapter.configDir)) })

	config, err := cli.LoadConfig(adapter.configPath)
	require.NoError(t, err)
	context, err := config.GetContext(helpers.CLIContextName)
	require.NoError(t, err)

	require.Equal(t, adapter.socketPath, context.Local.SocketPath)
	require.Equal(t, adapter.grpcEndpoint, context.ResolveQuicBaaSAddr())
	require.NotEqual(t, cli.DefaultQuicBaaSSocketPath, context.ResolveQuicBaaSAddr())
	require.Equal(t, "grpc", context.ResolveQuicBaaSTransport())
	require.Equal(t, "/certs/ca.crt", context.Local.QuicBaaSCACert)
}

// TestCreateTestConfigReportsUnwritableTempDir checks a temp directory that
// cannot be created fails with the typed error and leaves no config path.
func TestCreateTestConfigReportsUnwritableTempDir(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	adapter := &CLIAdapter{socketPath: "/run/platformd-it.sock", grpcEndpoint: "127.0.0.1:10443"}

	err := adapter.createTestConfig()

	var target ErrCLIConfigCreationFailed
	require.ErrorAs(t, err, &target)
	require.Empty(t, adapter.configPath)
}

func TestCLIAdapterParseInstallCACertificates(t *testing.T) {
	tests := []struct {
		name    string
		output  string
		want    *InstallCACertificatesResult
		wantErr bool
	}{
		{
			name:   "installed with count and path",
			output: `{"CertificatesInstalled":2,"InstallPath":"/usr/local/share/ca-certificates","Message":""}`,
			want: &InstallCACertificatesResult{
				Success:     true,
				Count:       2,
				InstallPath: "/usr/local/share/ca-certificates",
			},
		},
		{
			name:   "nothing installed with a message",
			output: `{"CertificatesInstalled":0,"InstallPath":"","Message":"already installed"}`,
			want: &InstallCACertificatesResult{
				Success: true,
				Message: "already installed",
			},
		},
		{
			name:    "output that is not JSON",
			output:  "Error: permission denied",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseInstallCACertificates([]byte(tt.output))
			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), "install-ca-certificates")
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestCLIAdapterParseUninstallCACertificates(t *testing.T) {
	tests := []struct {
		name    string
		output  string
		want    *UninstallCACertificatesResult
		wantErr bool
	}{
		{
			name:   "removed with count",
			output: `{"CertificatesRemoved":3,"Message":""}`,
			want: &UninstallCACertificatesResult{
				Success: true,
				Count:   3,
			},
		},
		{
			name:   "nothing removed with a message",
			output: `{"CertificatesRemoved":0,"Message":"nothing installed"}`,
			want: &UninstallCACertificatesResult{
				Success: true,
				Message: "nothing installed",
			},
		},
		{
			name:    "output that is not JSON",
			output:  "Error: permission denied",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseUninstallCACertificates([]byte(tt.output))
			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), "uninstall-ca-certificates")
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestCLIAdapterParseInit(t *testing.T) {
	tests := []struct {
		name    string
		output  string
		want    *InitResult
		wantErr bool
	}{
		{
			name:   "initialised CA info",
			output: `{"is_initialized":true,"common_name":"Platform Root CA","is_intermediate":false}`,
			want: &InitResult{
				Success:       true,
				IsInitialized: true,
				CommonName:    "Platform Root CA",
			},
		},
		{
			name:   "CA info that is not initialised",
			output: `{"is_initialized":false,"common_name":""}`,
			want:   &InitResult{Success: true},
		},
		{
			name:    "output that is not JSON",
			output:  "Error: CA already initialised",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseInit([]byte(tt.output))
			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), "ca init")
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}
