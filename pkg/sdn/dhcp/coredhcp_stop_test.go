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

package dhcp

import (
	"context"
	"log/slog"
	"os"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCoreDHCPServer_Stop_Running verifies Stop works on a server in running
// state, exercising stopAllServersLocked with cancel funcs and plugins.
func TestCoreDHCPServer_Stop_Running(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	srv := &CoreDHCPServer{
		config:      &ServerConfig{},
		stats:       NewStatsCollector(),
		logger:      slog.New(slog.NewTextHandler(os.Stderr, nil)),
		servers:     make(map[string]*server4.Server),
		plugins:     make(map[string]*IPAMPlugin),
		cancelFuncs: map[string]context.CancelFunc{"eth0": cancel},
	}
	srv.running.Store(true)

	err := srv.Stop(ctx)
	require.NoError(t, err)
	assert.False(t, srv.running.Load())
	assert.Empty(t, srv.cancelFuncs)
}
