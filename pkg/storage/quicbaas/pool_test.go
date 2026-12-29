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
	"strings"
	"testing"
	"time"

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
// build a pool from, and accepts the others.
func TestPool_ReachesTheSDK(t *testing.T) {
	// start returns what the SDK answers each client the factory builds. The
	// section has no TLS keys, which the SDK refuses once it accepted the
	// options, so an accepted pool gets the answer of a section without one.
	start := func(t *testing.T, pool string) []error {
		t.Helper()
		section := "  transport: grpc\n  address: localhost:10443\n" + pool
		factory, err := NewFactory(decodeConfig(t, section), logging.DefaultLogger(), nil)
		require.NoError(t, err)
		_, sdkErr := NewSDKClient(decodeConfig(t, section), nil)
		return []error{factory.Client().Start(context.Background()), sdkErr}
	}
	withoutPool := start(t, "")

	for name, tc := range map[string]struct {
		counts string
		want   string
	}{
		"accepted":           {"    min-connections: 1\n    max-connections: 2\n", ""},
		"no minimum":         {"    max-connections: 2\n", "minSize must be positive"},
		"minimum over limit": {"    min-connections: 5\n    max-connections: 2\n", "maxSize must be >= minSize"},
	} {
		t.Run(name, func(t *testing.T) {
			for i, err := range start(t, "  pool:\n"+tc.counts) {
				if tc.want == "" {
					require.EqualError(t, err, withoutPool[i].Error())
					continue
				}
				require.ErrorContains(t, err, tc.want)
			}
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
