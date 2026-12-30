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

package iso

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	"github.com/jeremyhahn/go-trusted-platform/pkg/trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWaitForCSServerReady_CanceledContextReturnsAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := waitForCSServerReady(ctx, createCSLogger(false), "192.0.2.1", time.Hour)
	require.ErrorIs(t, err, context.Canceled)
}

func TestWaitForCSServerReady_ExpiredTimeoutReportsUnreachable(t *testing.T) {
	err := waitForCSServerReady(context.Background(), createCSLogger(false), "192.0.2.1", 0)

	var msgErr *MessageError
	require.ErrorAs(t, err, &msgErr)
	assert.Contains(t, msgErr.Msg, "did not become reachable via ping")
}

func TestWaitForCSServerReadyUserNetwork_CanceledContextReturnsAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := waitForCSServerReadyUserNetwork(ctx, createCSLogger(false), &clientServerFlags{}, time.Hour)
	require.ErrorIs(t, err, context.Canceled)
}

func TestCoverage964_LoadCSDeviceProfile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "profile.yaml")
	require.NoError(t, os.WriteFile(good, []byte("name: edge-01\nmodel: x10\nzone: lab\n"), 0o600))
	bad := filepath.Join(dir, "bad.yaml")
	require.NoError(t, os.WriteFile(bad, []byte("name: [unclosed\n"), 0o600))

	profile, err := loadCSDeviceProfile(good)
	require.NoError(t, err)
	assert.Equal(t, "edge-01", profile.Name)
	assert.Equal(t, "x10", profile.Model)
	assert.Equal(t, "lab", profile.Zone)

	tests := []struct {
		name string
		path string
		msg  string
	}{
		{"unreadable", filepath.Join(dir, "absent.yaml"), "failed to read profile"},
		{"unparseable", bad, "failed to parse profile"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadCSDeviceProfile(tt.path)
			var wrapped *WrappedError
			require.ErrorAs(t, err, &wrapped)
			assert.Equal(t, tt.msg, wrapped.Msg)
		})
	}
}

func TestCoverage964_CSQEMUConfigs(t *testing.T) {
	flags := &clientServerFlags{
		diskSize:       "8G",
		diskCache:      "none",
		memory:         2048,
		cpus:           2,
		secureBoot:     true,
		serverHostPort: 18443,
		dnsHostPort:    18053,
		fido2Enable:    true,
		fido2Mode:      "virtual",
	}

	t.Run("tap networking", func(t *testing.T) {
		cfg := createCSQEMUConfig("/d.qcow2", "/w", "tap-c", "52:54:00:00:00:02", flags)
		assert.Equal(t, "/d.qcow2", cfg.DiskPath)
		assert.Equal(t, "8G", cfg.DiskSize)
		assert.Equal(t, "none", cfg.DiskCache)
		assert.Equal(t, 2048, cfg.Memory)
		assert.Equal(t, 2, cfg.CPUs)
		assert.Equal(t, "/w", cfg.WorkDir)
		assert.True(t, cfg.SecureBoot)
		assert.Equal(t, "tap-c", cfg.TapDevice)
		assert.Equal(t, "52:54:00:00:00:02", cfg.MACAddress)
		require.NotNil(t, cfg.FIDO2)
		assert.Equal(t, "virtual", cfg.FIDO2.Mode)
	})

	t.Run("user networking forwards the service ports", func(t *testing.T) {
		cfg := createCSUserNetworkQEMUConfig("/d.qcow2", "/w", flags)
		assert.Equal(t, "user", cfg.NetworkMode)
		assert.Empty(t, cfg.TapDevice)
		require.NotNil(t, cfg.FIDO2)

		forwards := map[string]int{}
		for _, pf := range cfg.PortForwards {
			forwards[fmt.Sprintf("%s/%d", pf.Protocol, pf.HostPort)] = pf.GuestPort
		}
		assert.Equal(t, 8443, forwards["tcp/18443"])
		assert.Equal(t, dns.DefaultPublicPort, forwards["tcp/18053"])
		assert.Equal(t, dns.DefaultPublicPort, forwards["udp/18053"])
		assert.Equal(t, 22, forwards["tcp/2222"])
	})

	t.Run("no FIDO2 when disabled", func(t *testing.T) {
		plain := &clientServerFlags{diskSize: "4G"}
		assert.Nil(t, createCSQEMUConfig("/d", "/w", "tap", "mac", plain).FIDO2)
		assert.Nil(t, createCSUserNetworkQEMUConfig("/d", "/w", plain).FIDO2)
	})
}

func TestCoverage964_CSClientCABundlePath(t *testing.T) {
	tests := []struct {
		strategy string
		want     string
	}{
		{"", "/ca.pem"},
		{string(trust.StrategyEmbedded), "/ca.pem"},
		{string(trust.StrategyDANE), ""},
		{string(trust.StrategySPKI), ""},
	}
	for _, tt := range tests {
		t.Run("strategy="+tt.strategy, func(t *testing.T) {
			got := csClientCABundlePath("/ca.pem", &clientServerFlags{bootstrapStrategy: tt.strategy})
			assert.Equal(t, tt.want, got)
		})
	}
}

// withCABundlePath points the package's fetched-bundle path at path for the
// test and restores it afterwards.
func withCABundlePath(t *testing.T, path string) {
	t.Helper()
	saved := csServerCABundlePath
	csServerCABundlePath = path
	t.Cleanup(func() { csServerCABundlePath = saved })
}

func TestCoverage964_VerifyCSPlatformdStatus(t *testing.T) {
	logger := createTestLogger(false)
	ctx := context.Background()

	newServer := func(t *testing.T, status int, body string) (*httptest.Server, int) {
		t.Helper()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/status" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		}))
		t.Cleanup(srv.Close)

		bundle := filepath.Join(t.TempDir(), "ca.pem")
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		require.NoError(t, os.WriteFile(bundle, certPEM, 0o600))
		withCABundlePath(t, bundle)

		u, err := url.Parse(srv.URL)
		require.NoError(t, err)
		port, err := strconv.Atoi(u.Port())
		require.NoError(t, err)
		return srv, port
	}

	t.Run("status OK trusts the fetched bundle", func(t *testing.T) {
		_, port := newServer(t, http.StatusOK, `{"tpm":"ready"}`)
		assert.NoError(t, verifyCSPlatformdStatus(ctx, logger, &clientServerFlags{serverHostPort: port}))
	})

	t.Run("status OK without TPM info still passes", func(t *testing.T) {
		_, port := newServer(t, http.StatusOK, `{}`)
		assert.NoError(t, verifyCSPlatformdStatus(ctx, logger, &clientServerFlags{serverHostPort: port}))
	})

	t.Run("non-200 status", func(t *testing.T) {
		_, port := newServer(t, http.StatusServiceUnavailable, "")
		err := verifyCSPlatformdStatus(ctx, logger, &clientServerFlags{serverHostPort: port})
		var msgErr *MessageError
		require.ErrorAs(t, err, &msgErr)
		assert.Equal(t, "unexpected status code: 503", msgErr.Msg)
	})

	t.Run("nothing listening", func(t *testing.T) {
		srv, port := newServer(t, http.StatusOK, "")
		srv.Close()
		err := verifyCSPlatformdStatus(ctx, logger, &clientServerFlags{serverHostPort: port})
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "failed to connect", wrapped.Msg)
	})
}

func TestCoverage964_ServerReadyWaitsStopOnCancel(t *testing.T) {
	logger := createTestLogger(false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	assert.ErrorIs(t, waitForCSServerReady(ctx, logger, "192.0.2.1", time.Minute), context.Canceled)
	assert.ErrorIs(t, waitForCSServerReadyUserNetwork(ctx, logger, &clientServerFlags{}, time.Minute), context.Canceled)
}

func TestCoverage964_FetchCSCABundle(t *testing.T) {
	logger := createTestLogger(false)
	out := filepath.Join(t.TempDir(), "ca.pem")

	t.Run("unknown strategy", func(t *testing.T) {
		err := fetchCSCABundle(context.Background(), logger, "127.0.0.1", out,
			&clientServerFlags{bootstrapStrategy: "no-such-strategy"})
		assert.ErrorAs(t, err, &ErrBootstrapClientCreate{})
		assert.NoFileExists(t, out)
	})

	t.Run("fetch fails when the context is done", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := fetchCSCABundle(ctx, logger, "127.0.0.1", out, &clientServerFlags{
			bootstrapStrategy: string(trust.StrategySPKI),
			bootstrapSPKIPin:  "00",
			bootstrapNoiseKey: "00",
		})
		assert.ErrorAs(t, err, &ErrCABundleFetch{})
		assert.NoFileExists(t, out)
	})
}

func TestCoverage964_CSServerUserNetworkStopsOnBadSetup(t *testing.T) {
	logger := createTestLogger(false)
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))

	tests := []struct {
		name  string
		flags *clientServerFlags
		msg   string
	}{
		{
			name:  "work directory under a file",
			flags: &clientServerFlags{serverWorkDir: filepath.Join(file, "w")},
			msg:   "failed to create server work directory",
		},
		{
			name: "missing platform config",
			flags: &clientServerFlags{
				serverWorkDir:    filepath.Join(dir, "w"),
				serverConfigPath: filepath.Join(dir, "absent.yaml"),
			},
			msg: "failed to read server platform config",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runCSServerVMUserNetwork(context.Background(), logger, tt.flags)
			var wrapped *WrappedError
			require.ErrorAs(t, err, &wrapped)
			assert.Equal(t, tt.msg, wrapped.Msg)
		})
	}
}

func TestCoverage964_RunClientServerTestRejectsBadFlags(t *testing.T) {
	tests := []struct {
		name  string
		flags *clientServerFlags
		msg   string
	}{
		{
			name:  "user network needs server-only",
			flags: &clientServerFlags{userNetwork: true},
			msg:   "--user-network only supports --server-only mode (single VM testing)",
		},
		{
			name:  "OVS and user network",
			flags: &clientServerFlags{userNetwork: true, serverOnly: true, useOVS: true},
			msg:   "--use-ovs and --user-network are mutually exclusive",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runClientServerTest(nil, tt.flags)
			var msgErr *MessageError
			require.ErrorAs(t, err, &msgErr)
			assert.Equal(t, tt.msg, msgErr.Msg)
		})
	}

	t.Run("invalid disk cache", func(t *testing.T) {
		assert.Error(t, runClientServerTest(nil, &clientServerFlags{diskCache: "bogus"}))
	})

	t.Run("user network runs the server leg", func(t *testing.T) {
		dir := t.TempDir()
		err := runClientServerTest(nil, &clientServerFlags{
			userNetwork:      true,
			serverOnly:       true,
			serverWorkDir:    filepath.Join(dir, "w"),
			serverConfigPath: filepath.Join(dir, "absent.yaml"),
		})
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "failed to read server platform config", wrapped.Msg)
	})
}
