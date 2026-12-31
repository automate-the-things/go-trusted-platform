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

package ca_test

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/internal/ca"
	"github.com/jeremyhahn/go-trusted-platform/internal/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/platform"
)

// TestRegistryStop_ClosesACAClientThatFailedOnce pins that a registry whose CA
// client did not close is neither started nor closed, refuses to start, and
// closes that client at the next Stop.
func TestRegistryStop_ClosesACAClientThatFailedOnce(t *testing.T) {
	registry, err := platform.NewRegistry(&platform.RegistryConfig{
		Logger:         logging.NewLogger(slog.LevelError, nil),
		QuicBaaSConfig: &quicbaas.Config{Transport: quicbaas.TransportEmbedded},
		CAConfig:       &ca.Config{Transport: ca.TransportEmbedded},
	})
	require.NoError(t, err)
	errClose, closes := errors.New("connection reset"), 0
	registry.CA().StartOverClient(func() error {
		if closes++; closes == 1 {
			return errClose
		}
		return nil
	})

	require.ErrorIs(t, registry.Stop(t.Context()), errClose)
	assert.False(t, registry.IsStarted())
	assert.False(t, registry.IsClosed())
	require.ErrorIs(t, registry.Start(t.Context(), nil), platform.ErrRegistryClosed{})

	require.NoError(t, registry.Stop(t.Context()))
	assert.Equal(t, 2, closes)
	assert.True(t, registry.IsClosed())
	require.NoError(t, registry.Stop(t.Context()))
	assert.Equal(t, 2, closes)
}

// TestAdapterStop_ClientIsNotHandedOutWhileItCloses pins that a caller that
// asks for the client while Stop closes it gets none, whether that close
// succeeds or fails, and that a failed close is tried again.
func TestAdapterStop_ClientIsNotHandedOutWhileItCloses(t *testing.T) {
	errClose := errors.New("connection reset")
	for name, firstClose := range map[string]error{"closed": nil, "close failed": errClose} {
		t.Run(name, func(t *testing.T) {
			adapter, err := ca.NewAdapter(&ca.Config{Transport: ca.TransportEmbedded}, logging.NewLogger(slog.LevelError, nil))
			require.NoError(t, err)
			closing, release, closes := make(chan struct{}), make(chan struct{}), 0
			adapter.StartOverClient(func() error {
				if closes++; closes > 1 {
					return nil
				}
				close(closing)
				<-release
				return firstClose
			})
			require.NotNil(t, adapter.Client())

			stopped := make(chan error, 1)
			go func() { stopped <- adapter.Stop(t.Context()) }()
			<-closing
			const callers = 8
			asking, handedOut := make(chan struct{}, callers), make(chan bool, callers)
			for range callers {
				go func() {
					asking <- struct{}{}
					handedOut <- adapter.Client() != nil
				}()
			}
			for range callers {
				<-asking
			}
			// The callers reach the adapter's lock while the close runs.
			time.Sleep(50 * time.Millisecond)
			close(release)

			require.ErrorIs(t, <-stopped, firstClose)
			for range callers {
				assert.False(t, <-handedOut)
			}
			assert.Nil(t, adapter.Client())
			assert.Equal(t, firstClose == nil, adapter.IsClosed())

			require.NoError(t, adapter.Stop(t.Context()))
			assert.True(t, adapter.IsClosed())
			assert.Nil(t, adapter.Client())
		})
	}
}
