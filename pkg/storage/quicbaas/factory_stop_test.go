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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// TestFactory_StopReturnsAndRetriesFailedStorageShutdown checks that a
// part other than the embedded server whose shutdown fails is reported and
// kept: Stop returns its error and leaves the factory open, so the caller
// does not drop a factory whose storage still runs, and the next Stop shuts
// that part down again (#3430).
func TestFactory_StopReturnsAndRetriesFailedStorageShutdown(t *testing.T) {
	storage := NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	stopErr := errors.New("storage still flushing")
	storage.StopError = stopErr
	f := &Factory{config: TestConfig(t), logger: logging.DefaultLogger(), storage: storage}

	require.ErrorIs(t, f.Stop(context.Background()), stopErr, "Stop hid a failed storage shutdown")
	assert.False(t, f.IsClosed(), "a failed storage shutdown marked the factory closed")
	require.ErrorIs(t, f.Stop(context.Background()), stopErr, "the second Stop hid the failing shutdown")
	assert.True(t, storage.IsStarted())

	storage.StopError = nil
	require.NoError(t, f.Stop(context.Background()))
	assert.True(t, f.IsClosed())
	assert.False(t, storage.IsStarted())
}

// TestFactory_DAOGettersRefuseOnceStopping checks that no DAO getter hands
// out a DAO once a Stop has begun: after a Stop that failed part way the
// storage may be closed, and the getters answer ErrFactoryStopping
// instead of a DAO over it; once stopped they answer ErrFactoryClosed
// (#3430).
func TestFactory_DAOGettersRefuseOnceStopping(t *testing.T) {
	storage := NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	f := &Factory{config: TestConfig(t), logger: logging.DefaultLogger(), storage: storage}

	getters := map[string]func() error{
		"UserDAO":          func() error { _, err := f.UserDAO(); return err },
		"RegistrationDAO":  func() error { _, err := f.RegistrationDAO(); return err },
		"InvitationDAO":    func() error { _, err := f.InvitationDAO(); return err },
		"WebAuthnDAO":      func() error { _, err := f.WebAuthnDAO(); return err },
		"DeviceDAO":        func() error { _, err := f.DeviceDAO(); return err },
		"DeviceProfileDAO": func() error { _, err := f.DeviceProfileDAO(); return err },
		"ZoneDAO":          func() error { _, err := f.ZoneDAO(); return err },
	}
	for _, name := range []string{"InvitationDAO", "DeviceDAO", "DeviceProfileDAO"} {
		require.NoError(t, getters[name](), "%s before Stop", name)
	}

	stopErr := errors.New("storage still flushing")
	storage.StopError = stopErr
	require.ErrorIs(t, f.Stop(context.Background()), stopErr)
	for name, get := range getters {
		assert.ErrorIs(t, get(), ErrFactoryStopping{}, "%s on a partly stopped factory", name)
	}

	storage.StopError = nil
	require.NoError(t, f.Stop(context.Background()))
	for name, get := range getters {
		assert.ErrorIs(t, get(), ErrFactoryClosed{}, "%s on a stopped factory", name)
	}
}

// TestFactory_FailedStartReturnsAndKeepsServerWhoseShutdownFailed checks
// that a Start that fails after the embedded server came up returns the
// server's failed shutdown with the start error, instead of discarding it,
// and keeps the server: Start is refused from then on, and Stop shuts the
// server down again until it stops (#3427).
func TestFactory_FailedStartReturnsAndKeepsServerWhoseShutdownFailed(t *testing.T) {
	cfg := TestConfig(t)
	require.True(t, cfg.IsEmbedded())
	srv, err := NewEmbeddedServer(cfg, logging.DefaultLogger())
	require.NoError(t, err)
	// A started server without a service: the client refuses it, so
	// Start fails after the server came up.
	srv.server = &quicbaassdk.Server{}
	srv.started.Store(true)
	f := &Factory{config: cfg, logger: logging.DefaultLogger(), embeddedServer: srv, client: &Client{}}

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

	err = f.Start(context.Background())
	require.ErrorIs(t, err, ErrEmbeddedServiceRequired{}, "the start error was lost")
	require.ErrorIs(t, err, shutdownErr, "the failed server shutdown was discarded")
	assert.Equal(t, 1, calls)
	assert.False(t, f.IsClosed())
	require.ErrorIs(t, f.Start(context.Background()), ErrFactoryClosed{}, "a factory holding a running server restarted")
	_, err = f.InvitationDAO()
	require.ErrorIs(t, err, ErrFactoryStopping{})

	require.ErrorIs(t, f.Stop(context.Background()), shutdownErr, "Stop hid the failing shutdown")
	assert.Equal(t, 2, calls)
	require.NoError(t, f.Stop(context.Background()))
	assert.Equal(t, 3, calls)
	assert.True(t, f.IsClosed())
	assert.False(t, srv.IsStarted())
}
