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
