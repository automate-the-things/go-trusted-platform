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

package bmc

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// withStubbedHostMACDiscovery swaps the package-level discoverHostMACs
// hook for the duration of a test so no BMC or network is touched.
func withStubbedHostMACDiscovery(t *testing.T, fn func(context.Context, *bmc.Config, *slog.Logger) ([]string, error)) {
	t.Helper()
	prev := discoverHostMACs
	discoverHostMACs = fn
	t.Cleanup(func() { discoverHostMACs = prev })
}

func execMACCommand(t *testing.T, getFlags func() *cli.CommonFlags, args ...string) error {
	t.Helper()
	cmd := newMACCommand(getFlags)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	return cmd.Execute()
}

func TestMACCommand_Flags(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{OutputFormat: cli.OutputFormatJSON}
	}

	cmd := newMACCommand(getFlags)
	require.NotNil(t, cmd)
	assert.Equal(t, "mac", cmd.Use)

	// Same standalone flag set as system-info's --bmc-host mode.
	for _, flagName := range []string{"bmc-host", "bmc-port", "bmc-user", "bmc-pass", "bmc-pass-file", "bmc-protocol"} {
		flag := cmd.Flag(flagName)
		require.NotNil(t, flag, "flag %s should exist", flagName)
	}

	// Same daemon flag set as system-info.
	for _, flagName := range []string{"server-url", "ca-cert", "client-cert", "client-key", "profile-id"} {
		require.NotNil(t, cmd.Flag(flagName), "flag %s should exist", flagName)
	}
}

func TestMACCommand_Run(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		stub    func(context.Context, *bmc.Config, *slog.Logger) ([]string, error)
		wantErr error
		verify  func(t *testing.T, cfg *bmc.Config)
	}{
		{
			name: "happy path over explicit IPMI",
			args: []string{
				"--bmc-host", "192.0.2.10",
				"--bmc-user", "admin",
				"--bmc-pass", "secret",
				"--bmc-protocol", "ipmi",
			},
			stub: func(_ context.Context, _ *bmc.Config, _ *slog.Logger) ([]string, error) {
				return []string{"00:25:90:00:02:aa"}, nil
			},
			verify: func(t *testing.T, cfg *bmc.Config) {
				assert.Equal(t, "192.0.2.10", cfg.Address)
				assert.Equal(t, bmc.ProtocolIPMI, cfg.Protocol)
				assert.Equal(t, 623, cfg.Port, "IPMI protocol should default to port 623")
				assert.Equal(t, "admin", cfg.Username)
			},
		},
		{
			name: "explicit --bmc-port overrides the protocol default",
			args: []string{
				"--bmc-host", "192.0.2.10",
				"--bmc-user", "admin",
				"--bmc-pass", "secret",
				"--bmc-protocol", "ipmi",
				"--bmc-port", "6230",
			},
			stub: func(_ context.Context, _ *bmc.Config, _ *slog.Logger) ([]string, error) {
				return []string{"00:25:90:00:02:aa"}, nil
			},
			verify: func(t *testing.T, cfg *bmc.Config) {
				assert.Equal(t, 6230, cfg.Port)
			},
		},
		{
			name:    "neither --bmc-host nor a profile returns ErrBMCNoMode",
			args:    []string{"--bmc-user", "admin", "--bmc-pass", "secret"},
			wantErr: ErrBMCNoMode{},
		},
		{
			name:    "--bmc-host with a profile returns ErrBMCFlagConflict",
			args:    withArgs(standaloneIPMIArgs, "--profile-id", "42"),
			wantErr: ErrBMCFlagConflict{Fields: []string{"--bmc-host", "--server-url/--profile-id"}},
		},
		{
			name:    "a profile without --server-url returns ErrServerURLRequired",
			args:    []string{"--profile-id", "42"},
			wantErr: ErrServerURLRequired{},
		},
		{
			name:    "--server-url without a profile returns ErrProfileIDRequired",
			args:    []string{"--server-url", "https://platform.invalid"},
			wantErr: ErrProfileIDRequired{},
		},
		{
			name: "missing --bmc-user returns ErrBMCMissingCredential",
			args: []string{
				"--bmc-host", "192.0.2.10",
				"--bmc-pass", "secret",
				"--bmc-protocol", "ipmi",
			},
			wantErr: ErrBMCMissingCredential{Field: "username (set --bmc-user)"},
		},
		{
			name: "invalid protocol returns ErrBMCInvalidProtocol",
			args: []string{
				"--bmc-host", "192.0.2.10",
				"--bmc-user", "admin",
				"--bmc-pass", "secret",
				"--bmc-protocol", "telnet",
			},
			wantErr: ErrBMCInvalidProtocol{Value: "telnet"},
		},
		{
			name: "discovery failure is propagated",
			args: []string{
				"--bmc-host", "192.0.2.10",
				"--bmc-user", "admin",
				"--bmc-pass", "secret",
				"--bmc-protocol", "ipmi",
			},
			stub: func(_ context.Context, _ *bmc.Config, _ *slog.Logger) ([]string, error) {
				return nil, bmc.ErrMACDiscoveryUnsupported{Protocol: bmc.ProtocolIPMI}
			},
			wantErr: bmc.ErrMACDiscoveryUnsupported{Protocol: bmc.ProtocolIPMI},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotConfig *bmc.Config
			stub := tc.stub
			if stub == nil {
				stub = func(_ context.Context, _ *bmc.Config, _ *slog.Logger) ([]string, error) {
					t.Fatal("discoverHostMACs must not be invoked on this path")
					return nil, nil
				}
			}
			withStubbedHostMACDiscovery(t, func(ctx context.Context, cfg *bmc.Config, logger *slog.Logger) ([]string, error) {
				gotConfig = cfg
				return stub(ctx, cfg, logger)
			})

			getFlags := func() *cli.CommonFlags {
				return &cli.CommonFlags{OutputFormat: cli.OutputFormatJSON}
			}
			err := execMACCommand(t, getFlags, tc.args...)
			if tc.wantErr != nil {
				require.Error(t, err)
				assert.EqualError(t, err, tc.wantErr.Error())
				return
			}
			require.NoError(t, err)
			require.NotNil(t, gotConfig, "expected discovery to receive the standalone config")
			if tc.verify != nil {
				tc.verify(t, gotConfig)
			}
		})
	}
}

// TestMACCommand_ThroughTheDaemon reads the addresses from the real platformd
// handler, and never from the BMC itself.
func TestMACCommand_ThroughTheDaemon(t *testing.T) {
	withStubbedHostMACDiscovery(t, func(context.Context, *bmc.Config, *slog.Logger) ([]string, error) {
		t.Error("the command asked the BMC itself")
		return nil, nil
	})
	server := newBMCRESTServer(t)
	args := func(profile string) []string {
		return []string{"mac", "--server-url", server.URL, "--profile-id", profile}
	}

	out, err := runBMC(t, jsonGetFlags(), args("42")...)
	require.NoError(t, err)
	assert.JSONEq(t, `{"profile_id":"42","macs":["00:25:90:aa:bb:01","00:25:90:aa:bb:02"]}`, out)

	out, err = runBMC(t, tableGetFlags(), args("42")...)
	require.NoError(t, err)
	assert.Equal(t, "Profile: 42\nMAC:     00:25:90:aa:bb:01\nMAC:     00:25:90:aa:bb:02\n", out)

	_, err = runBMC(t, jsonGetFlags(), args(restUnsupportedProfile)...)
	var refused ErrUnexpectedStatus
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, http.StatusNotImplemented, refused.StatusCode)
}

// TestMACCommand_Standalone reads the addresses from the BMC that --bmc-host
// names, with no platformd.
func TestMACCommand_Standalone(t *testing.T) {
	var asked string
	withStubbedHostMACDiscovery(t, func(_ context.Context, cfg *bmc.Config, _ *slog.Logger) ([]string, error) {
		asked = cfg.Address
		return []string{"00:25:90:aa:bb:01", "00:25:90:aa:bb:02"}, nil
	})
	args := withArgs([]string{"mac"}, standaloneIPMIArgs...)

	out, err := runBMC(t, jsonGetFlags(), args...)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.10", asked)
	assert.JSONEq(t, `{"host":"192.0.2.10","macs":["00:25:90:aa:bb:01","00:25:90:aa:bb:02"]}`, out)

	out, err = runBMC(t, tableGetFlags(), args...)
	require.NoError(t, err)
	assert.Equal(t, "Host: 192.0.2.10\nMAC:  00:25:90:aa:bb:01\nMAC:  00:25:90:aa:bb:02\n", out)
}

func TestErrBMCStandaloneRequiredMessage(t *testing.T) {
	err := ErrBMCStandaloneRequired{Command: "mac"}
	assert.Equal(t, "bmc: mac is a standalone-only command; set --bmc-host", err.Error())
}
