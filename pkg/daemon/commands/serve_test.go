// Copyright (c) 2024 Jeremy Hahn
// Copyright (c) 2024 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed under the GNU Affero General Public
// License v3.0 and a Commercial License. See LICENSE file in the root
// directory.

package commands

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

func TestBuildChallengeMap_FollowsTheConfiguredChallenges(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{name: "none", in: nil, want: []string{}},
		{name: "all four", in: []string{"http-01", "dns-01", "enroll-01", "endorse-01"}, want: []string{"dns-01", "endorse-01", "enroll-01", "http-01"}},
		{name: "duplicates collapse", in: []string{"http-01", "http-01"}, want: []string{"http-01"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildChallengeMap(tc.in, nil, v1.ACMEDeviceAttestConfig{})
			require.NoError(t, err)
			keys := make([]string, 0, len(got))
			for k, verify := range got {
				assert.NotNil(t, verify, k)
				keys = append(keys, k)
			}
			sort.Strings(keys)
			assert.Equal(t, tc.want, keys)
		})
	}
}

func TestDaemonServerSANs_CollectsAndDeduplicatesNames(t *testing.T) {
	assert.Equal(t, daemonSANs{}, daemonServerSANs(nil))

	primary := &v1.Config{}
	primary.Certificate.Subject.CommonName = "node1.example.internal"
	primary.Certificate.SANS = &trustedca.CASubjectAlternativeNames{DNS: []string{"api.example.internal", "node1"}}
	legacy := &v1.Config{}
	legacy.Certificate.Subject.CommonName = " legacy.example.internal "
	legacy.Certificate.SANS = &trustedca.CASubjectAlternativeNames{DNS: []string{"", "api.example.internal"}}

	a := &app.App{
		Hostname:         "node1",
		Domain:           "example.internal",
		WebServices:      []*v1.Config{nil, primary},
		WebServiceConfig: legacy,
	}
	sans := daemonServerSANs(a)
	assert.Equal(t, []string{
		"node1",
		"node1.example.internal",
		"example.internal",
		"api.example.internal",
		"legacy.example.internal",
	}, sans.DNS)
	for _, ip := range sans.IPs {
		assert.NotEqual(t, "127.0.0.1", ip, "loopback is never a server SAN")
		assert.NotEqual(t, "::1", ip, "loopback is never a server SAN")
	}
}

func TestDaemonServerSANs_HostnameOnly(t *testing.T) {
	sans := daemonServerSANs(&app.App{Hostname: "solo"})
	assert.Equal(t, []string{"solo"}, sans.DNS, "no domain: no FQDN is invented")
}

func TestInitVTPMServiceOnConfig(t *testing.T) {
	t.Run("nil app or config is a no-op", func(t *testing.T) {
		cfg := &daemon.Config{}
		initVTPMServiceOnConfig(newTestLogger(), nil, cfg)
		assert.Nil(t, cfg.VTPMService)
		initVTPMServiceOnConfig(newTestLogger(), &app.App{}, nil)
	})
	t.Run("an injected service is kept", func(t *testing.T) {
		injected, err := vtpm.NewService(&vtpm.Config{BaseDir: t.TempDir()}, newTestLogger(), nil)
		require.NoError(t, err)
		cfg := &daemon.Config{VTPMService: injected}
		initVTPMServiceOnConfig(newTestLogger(), &app.App{VTPMConfig: &vtpm.Config{BaseDir: t.TempDir()}}, cfg)
		assert.Same(t, injected, cfg.VTPMService)
	})
	t.Run("wires the service under the configured base dir", func(t *testing.T) {
		base := t.TempDir()
		logger, logs := bufferLogger()
		cfg := &daemon.Config{}
		initVTPMServiceOnConfig(logger, &app.App{VTPMConfig: &vtpm.Config{BaseDir: base}, CA: newFakeKeystoreCA(t)}, cfg)
		require.NotNil(t, cfg.VTPMService)
		assert.DirExists(t, filepath.Join(base, "bundles"))
		assert.DirExists(t, filepath.Join(base, "templates"))
		assert.Contains(t, logs.String(), "vTPM service initialized")
	})
	t.Run("an invalid config leaves the service unset", func(t *testing.T) {
		logger, logs := bufferLogger()
		cfg := &daemon.Config{}
		initVTPMServiceOnConfig(logger, &app.App{VTPMConfig: &vtpm.Config{BaseDir: t.TempDir(), PCRBanks: []string{"md5"}}}, cfg)
		assert.Nil(t, cfg.VTPMService)
		assert.Contains(t, logs.String(), "vTPM service creation failed")
	})
}

func TestNewComputeOrchestrator_UncompiledProviderFailsClosed(t *testing.T) {
	vtpmSvc, err := vtpm.NewService(&vtpm.Config{BaseDir: t.TempDir()}, newTestLogger(), nil)
	require.NoError(t, err)

	cases := []struct {
		name string
		vtpm vtpm.VTPMService
	}{
		{name: "without a vTPM service"},
		{name: "with a vTPM service", vtpm: vtpmSvc},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &app.App{ComputeConfig: &compute.OrchestratorConfig{Provider: compute.ProviderKind("no-such-provider")}}
			orch, err := newComputeOrchestrator(newTestLogger(), a, "", tc.vtpm)
			assert.Nil(t, orch)
			var notCompiled *compute.ErrComputeProviderNotCompiled
			require.ErrorAs(t, err, &notCompiled)
			assert.Equal(t, compute.ProviderKind("no-such-provider"), notCompiled.Provider)
		})
	}
}

// serveGlobals sets the serve command's package state for one test and puts
// the previous values back afterwards.
func serveGlobals(t *testing.T, a *app.App, grpc, quic bool) {
	t.Helper()
	prevApp, prevSocket := App, serveSocketPath
	prevREST, prevGRPC, prevQUIC, prevMCP := serveEnableREST, serveEnableGRPC, serveEnableQUIC, serveEnableMCP
	prevSkipIAM, prevMTLS := serveSkipIAM, serveEnableMTLS
	t.Cleanup(func() {
		App, serveSocketPath = prevApp, prevSocket
		serveEnableREST, serveEnableGRPC, serveEnableQUIC, serveEnableMCP = prevREST, prevGRPC, prevQUIC, prevMCP
		serveSkipIAM, serveEnableMTLS = prevSkipIAM, prevMTLS
	})
	App = a
	serveSocketPath = filepath.Join(shortSocketDir(t), "platformd.sock")
	serveEnableREST, serveEnableGRPC, serveEnableQUIC, serveEnableMCP = false, grpc, quic, false
	serveSkipIAM, serveEnableMTLS = true, false
}

func quietCommand() *cobra.Command {
	cmd := &cobra.Command{}
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	return cmd
}

func TestRunDaemonOnly_TLSTransportWithoutAppRefusesToStart(t *testing.T) {
	cases := []struct {
		name       string
		grpc, quic bool
	}{
		{name: "gRPC TCP", grpc: true},
		{name: "QUIC", quic: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serveGlobals(t, nil, tc.grpc, tc.quic)
			err := runDaemonOnly(quietCommand(), context.Background(), make(chan os.Signal, 1), newTestLogger(), nil)
			var startup ErrServeStartup
			require.ErrorAs(t, err, &startup)
			assert.Equal(t, "daemon TLS identity provisioning", startup.Phase)
			assert.ErrorAs(t, err, &ErrTLSIdentityRequiresApp{})
			_, statErr := os.Stat(serveSocketPath)
			assert.True(t, errors.Is(statErr, os.ErrNotExist), "nothing is bound when startup is refused")
		})
	}
}

func TestRunWithWebservices_EarlyStartupFailures(t *testing.T) {
	cases := []struct {
		name      string
		app       *app.App
		wantPhase string
		wantCause error
	}{
		{
			name:      "no CA configured",
			app:       &app.App{},
			wantPhase: "CA initialization",
			wantCause: app.ErrCANotConfigured{},
		},
		{
			name: "no storage for the ACME DAO",
			app: &app.App{
				CA:                      newFakeKeystoreCA(t),
				WebServiceKeyAttributes: map[string]*xkmssdk.KeyAttributes{},
			},
			wantPhase: "ACME DAO factory",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serveGlobals(t, tc.app, false, false)
			err := runWithWebservices(quietCommand(), context.Background(), make(chan os.Signal, 1), newTestLogger(), nil)
			var startup ErrServeStartup
			require.ErrorAs(t, err, &startup)
			assert.Equal(t, tc.wantPhase, startup.Phase)
			if tc.wantCause != nil {
				assert.ErrorIs(t, err, tc.wantCause)
			}
		})
	}
}

func TestApplyDaemonTLSIdentity_UnwritableTLSDirFailsClosed(t *testing.T) {
	platformDir := regularFile(t)
	cfg := tlsTransportConfig()

	err := applyDaemonTLSIdentity(context.Background(), newTestLogger(), &app.App{CA: newFakeKeystoreCA(t), PlatformDir: platformDir}, cfg, true)
	var persist ErrProvisionPersist
	require.ErrorAs(t, err, &persist)
	assert.Equal(t, daemonTLSDir(platformDir), persist.Path)
	assert.Error(t, persist.Cause)
	assert.Nil(t, cfg.TLSIdentity, "no identity is served when the TLS directory cannot be created")
	assert.Nil(t, cfg.MTLSClientCAPool)
	assert.False(t, cfg.EnableMTLS)
}
