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

package quicbaas

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// decodeConfig reads a quicbaas section the way platformd reads its
// configuration file.
func decodeConfig(t *testing.T, section string) *Config {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("quicbaas:\n"+section)))
	cfg := &Config{}
	require.NoError(t, v.UnmarshalKey("quicbaas", cfg))
	return cfg
}

// TestPool_ReachesTheSDK pins that the pool counts of the configuration file
// reach both grpc clients the factory builds: the SDK refuses counts it cannot
// build a pool from, and builds both clients from the others.
func TestPool_ReachesTheSDK(t *testing.T) {
	const section = "  transport: grpc\n  address: localhost:10443\n"

	// The configuration has no keys for the client's TLS credentials, which the
	// SDK needs, so the test gives them to the two functions that build the
	// clients.
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	credentials := quicbaas.WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots})

	t.Run("accepted", func(t *testing.T) {
		cfg := decodeConfig(t, "  transport: grpc\n  address: "+server.Listener.Addr().String()+"\n"+
			"  pool:\n    min-connections: 1\n    max-connections: 2\n")
		factory, err := NewFactory(cfg, logging.DefaultLogger(), nil)
		require.NoError(t, err)
		client, err := factory.Client().createSDKClient(nil, credentials)
		require.NoError(t, err)
		require.NoError(t, client.Close())
		sdkClient, err := createGRPCSDKClient(cfg, credentials)
		require.NoError(t, err)
		require.NoError(t, sdkClient.Close())
	})

	for name, tc := range map[string]struct {
		counts string
		want   string
	}{
		"no minimum":         {"    max-connections: 2\n", "minSize must be positive"},
		"minimum over limit": {"    min-connections: 5\n    max-connections: 2\n", "maxSize must be >= minSize"},
	} {
		t.Run(name, func(t *testing.T) {
			invalid := section + "  pool:\n" + tc.counts
			factory, err := NewFactory(decodeConfig(t, invalid), logging.DefaultLogger(), nil)
			require.NoError(t, err)
			require.ErrorContains(t, factory.Client().Start(context.Background()), tc.want)
			_, err = NewSDKClient(decodeConfig(t, invalid), nil)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

// TestPool_RefusedWhereItIsIgnored pins that Validate refuses a pool on a
// transport without one, and an idle limit, instead of ignoring them.
func TestPool_RefusedWhereItIsIgnored(t *testing.T) {
	for _, transport := range []string{"embedded", "unix", "rest", "quic"} {
		cfg := decodeConfig(t, "  transport: "+transport+"\n  address: localhost:10443\n"+
			"  unix-socket: /run/quicbaas.sock\n  data-dir: data\n  spiffe-trust-domain: example.internal\n"+
			"  pool:\n    min-connections: 1\n    max-connections: 2\n")
		var invalid ErrInvalidConfig
		require.ErrorAs(t, cfg.Validate(), &invalid, transport)
		assert.Equal(t, "Pool", invalid.Field, transport)
	}

	cfg := decodeConfig(t, "  transport: grpc\n  address: localhost:10443\n"+
		"  pool:\n    min-connections: 1\n    max-connections: 2\n    max-idle-time: 1m\n")
	assert.Equal(t, time.Minute, cfg.Pool.MaxIdleTime)
	var invalid ErrInvalidConfig
	require.ErrorAs(t, cfg.Validate(), &invalid)
	assert.Equal(t, "Pool.MaxIdleTime", invalid.Field)
}
