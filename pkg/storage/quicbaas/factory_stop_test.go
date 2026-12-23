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


// closeFailingSDK is a go-quicbaas client whose Close fails while err is
// set; it counts the calls so a test sees whether a retry reached it.
type closeFailingSDK struct {
	quicbaassdk.Client
	err   error
	calls int
}

func (c *closeFailingSDK) Close() error {
	c.calls++
	return c.err
}

// TestSDKClient_CloseRetriesAfterFailedClose checks that an SDK client whose
// close failed stays open: Close returns the error each time it fails, a
// later Close closes the underlying client again instead of answering a
// false success, and once it succeeds no further Close reaches it (#3466).
func TestSDKClient_CloseRetriesAfterFailedClose(t *testing.T) {
	closeErr := errors.New("stream still draining")
	sdk := &closeFailingSDK{err: closeErr}
	c := &SDKClient{client: sdk, config: TestConfig(t)}

	require.ErrorIs(t, c.Close(), closeErr)
	assert.False(t, c.IsClosed(), "a failed close marked the SDK client closed")
	require.ErrorIs(t, c.Close(), closeErr, "the second Close hid a persistent close failure")
	assert.Equal(t, 2, sdk.calls, "the second Close did not close the client again")

	sdk.err = nil
	require.NoError(t, c.Close())
	assert.True(t, c.IsClosed())
	require.NoError(t, c.Close())
	assert.Equal(t, 3, sdk.calls, "a Close after a successful close closed the client again")
}

// TestClient_StopReturnsAndRetriesFailedSDKClose checks that a client whose
// SDK close failed returns the error and stays started, so a later Stop
// closes the SDK client again, instead of logging the failure and reporting
// the client stopped (#3466).
func TestClient_StopReturnsAndRetriesFailedSDKClose(t *testing.T) {
	closeErr := errors.New("stream still draining")
	sdk := &closeFailingSDK{err: closeErr}
	c := &Client{config: TestConfig(t), logger: logging.DefaultLogger(), sdk: sdk}
	c.started.Store(true)

	require.ErrorIs(t, c.Stop(context.Background()), closeErr, "Stop hid a failed SDK close")
	assert.True(t, c.IsStarted(), "a failed SDK close reported the client stopped")
	assert.False(t, c.IsClosed(), "a failed SDK close marked the client closed")
	require.ErrorIs(t, c.Stop(context.Background()), closeErr, "the second Stop hid a persistent close failure")
	assert.Equal(t, 2, sdk.calls)

	sdk.err = nil
	require.NoError(t, c.Stop(context.Background()))
	assert.Equal(t, 3, sdk.calls)
	assert.True(t, c.IsClosed())
	assert.False(t, c.IsStarted())
}

// TestFactory_StopRetriesFailedClientCloses checks the factory over both
// client implementations: while the SDK client wrapper and the client fail
// to close, every Stop returns both errors and closes them again, and the
// factory stays open; after a transient failure clears, Stop closes each
// once more and the factory is closed (#3466).
func TestFactory_StopRetriesFailedClientCloses(t *testing.T) {
	wrapperErr := errors.New("wrapper stream still draining")
	clientErr := errors.New("client stream still draining")
	wrapped := &closeFailingSDK{err: wrapperErr}
	inner := &closeFailingSDK{err: clientErr}
	cfg := TestConfig(t)
	client := &Client{config: cfg, logger: logging.DefaultLogger(), sdk: inner}
	client.started.Store(true)
	f := &Factory{
		config:    cfg,
		logger:    logging.DefaultLogger(),
		client:    client,
		sdkClient: &SDKClient{client: wrapped, config: cfg},
	}

	for attempt := 1; attempt <= 2; attempt++ {
		err := f.Stop(context.Background())
		require.ErrorIs(t, err, wrapperErr, "Stop %d hid the SDK client wrapper's failed close", attempt)
		require.ErrorIs(t, err, clientErr, "Stop %d hid the client's failed close", attempt)
		assert.False(t, f.IsClosed(), "Stop %d marked a factory with open clients closed", attempt)
		assert.Equal(t, attempt, wrapped.calls, "Stop %d did not close the wrapper again", attempt)
		assert.Equal(t, attempt, inner.calls, "Stop %d did not close the client again", attempt)
	}

	wrapped.err, inner.err = nil, nil
	require.NoError(t, f.Stop(context.Background()))
	assert.True(t, f.IsClosed())
	assert.Equal(t, 3, wrapped.calls)
	assert.Equal(t, 3, inner.calls)
	require.NoError(t, f.Stop(context.Background()))
	assert.Equal(t, 3, wrapped.calls, "a Stop after a full shutdown closed the wrapper again")
	assert.Equal(t, 3, inner.calls, "a Stop after a full shutdown closed the client again")
}
