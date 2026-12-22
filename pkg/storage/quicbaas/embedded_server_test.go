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

package quicbaas

import (
	"context"
	"errors"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEmbeddedServer_StopReturnsShutdownError checks that a failed shutdown
// reaches the caller and leaves the server started, so a later Stop tries
// again instead of reporting a live server stopped.
func TestEmbeddedServer_StopReturnsShutdownError(t *testing.T) {
	srv, err := NewEmbeddedServer(TestConfig(t), logging.DefaultLogger())
	require.NoError(t, err)
	srv.server = &quicbaassdk.Server{}
	srv.started.Store(true)

	shutdownErr := errors.New("listener still bound")
	calls := 0
	original := shutdownEmbeddedServer
	shutdownEmbeddedServer = func(context.Context, *quicbaassdk.Server) error {
		calls++
		if calls == 1 {
			return shutdownErr
		}
		return nil
	}
	t.Cleanup(func() { shutdownEmbeddedServer = original })

	err = srv.Stop(context.Background())
	require.ErrorIs(t, err, shutdownErr)
	assert.True(t, srv.IsStarted(), "a failed shutdown reported the server stopped")
	assert.False(t, srv.IsClosed(), "a failed shutdown marked the server closed")

	require.NoError(t, srv.Stop(context.Background()))
	assert.Equal(t, 2, calls, "the second Stop did not shut the server down again")
	assert.False(t, srv.IsStarted())
	assert.True(t, srv.IsClosed())
}

// TestFactory_StopRetriesFailedEmbeddedShutdown checks that a Factory whose
// embedded server did not shut down stays open: a second Stop shuts the
// server down again and returns its error while it still fails, instead of
// reporting the factory stopped with the server still running.
func TestFactory_StopRetriesFailedEmbeddedShutdown(t *testing.T) {
	cfg := TestConfig(t)
	require.True(t, cfg.IsEmbedded())
	srv, err := NewEmbeddedServer(cfg, logging.DefaultLogger())
	require.NoError(t, err)
	srv.server = &quicbaassdk.Server{}
	srv.started.Store(true)
	f := &Factory{config: cfg, logger: logging.DefaultLogger(), embeddedServer: srv}

	shutdownErr := errors.New("listener still bound")
	calls := 0
	original := shutdownEmbeddedServer
	shutdownEmbeddedServer = func(context.Context, *quicbaassdk.Server) error {
		calls++
		if calls <= 2 {
			return shutdownErr
		}
		return nil
	}
	t.Cleanup(func() { shutdownEmbeddedServer = original })

	require.ErrorIs(t, f.Stop(context.Background()), shutdownErr)
	assert.False(t, f.IsClosed(), "a failed shutdown marked the factory closed")
	require.ErrorIs(t, f.Start(context.Background()), ErrFactoryClosed{}, "a half-stopped factory restarted")

	require.ErrorIs(t, f.Stop(context.Background()), shutdownErr, "the second Stop hid a failing shutdown")
	assert.Equal(t, 2, calls, "the second Stop did not shut the server down again")
	assert.False(t, f.IsClosed())

	require.NoError(t, f.Stop(context.Background()))
	assert.Equal(t, 3, calls)
	assert.True(t, f.IsClosed())
	assert.False(t, srv.IsStarted())

	require.NoError(t, f.Stop(context.Background()))
	assert.Equal(t, 3, calls, "a Stop after a full shutdown shut the server down again")
}
