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
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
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
	// The invitation DAO is served from the qrdb data store.
	f := &Factory{config: TestConfig(t), logger: logging.DefaultLogger(), storage: storage, kvStore: newIndexServingStore()}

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

// failEmbeddedStart makes the embedded server's start fail: the server is
// built (a bare one, so nothing real runs), its start returns startErr when
// set, and its shutdown fails until it has been called failures times. It
// returns the shutdown call count and how many servers were built.
func failEmbeddedStart(t *testing.T, startErr, shutdownErr error, failures int) (shutdowns, built *int) {
	t.Helper()
	shutdowns, built = new(int), new(int)
	origNew, origStart, origShutdown := newEmbeddedQuicBaaSServer, startEmbeddedQuicBaaSServer, shutdownEmbeddedServer
	newEmbeddedQuicBaaSServer = func(*quicbaassdk.ServerFullConfig, ...quicbaassdk.ServerOption) (*quicbaassdk.Server, error) {
		*built++
		return &quicbaassdk.Server{}, nil
	}
	startEmbeddedQuicBaaSServer = func(*quicbaassdk.Server) error { return startErr }
	shutdownEmbeddedServer = func(context.Context, *quicbaassdk.Server) error {
		*shutdowns++
		if *shutdowns <= failures {
			return shutdownErr
		}
		return nil
	}
	t.Cleanup(func() {
		newEmbeddedQuicBaaSServer, startEmbeddedQuicBaaSServer, shutdownEmbeddedServer = origNew, origStart, origShutdown
	})
	return shutdowns, built
}

// TestEmbeddedServer_FailedStartKeepsServerWhoseShutdownFailed checks that
// a server built by a start that then fails is shut down, and kept when that
// shutdown fails too: the start returns both errors, the server reports it
// still holds a server, a second start does not build another over it, and
// Stop shuts it down even though it never started (#3466). It covers a
// failed server start and a server that never reports ready.
func TestEmbeddedServer_FailedStartKeepsServerWhoseShutdownFailed(t *testing.T) {
	startErr := errors.New("listener bind failed")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, tc := range map[string]struct {
		ctx      context.Context
		startErr error
		want     error
	}{
		"server start fails":    {ctx: context.Background(), startErr: startErr, want: startErr},
		"server is never ready": {ctx: canceled, want: context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			shutdownErr := errors.New("listener still bound")
			shutdowns, built := failEmbeddedStart(t, tc.startErr, shutdownErr, 1)
			srv, err := NewEmbeddedServer(TestConfig(t), logging.DefaultLogger())
			require.NoError(t, err)

			err = srv.Start(tc.ctx)
			require.ErrorIs(t, err, tc.want, "the start error was lost")
			require.ErrorIs(t, err, shutdownErr, "the failed cleanup shutdown was discarded")
			assert.Equal(t, 1, *shutdowns, "a failed start did not shut its server down")
			assert.False(t, srv.IsStarted())
			assert.True(t, srv.holdsServer(), "a server whose cleanup failed escaped shutdown tracking")

			require.ErrorIs(t, srv.Start(context.Background()), errEmbeddedServerHeld, "a second server was built over a held one")
			assert.Equal(t, 1, *built)

			require.NoError(t, srv.Stop(context.Background()))
			assert.Equal(t, 2, *shutdowns, "Stop skipped the held server's shutdown")
			assert.False(t, srv.holdsServer())
			assert.True(t, srv.IsClosed())
		})
	}
}

// TestFactory_FailedStartKeepsEmbeddedServerWhoseStartupCleanupFailed checks
// that a factory whose embedded server failed to start, and then failed to
// shut down, keeps that server: Start returns the start and shutdown errors,
// is refused from then on, and Stop shuts the server down again until it
// stops, instead of reporting a server that still owns resources stopped
// (#3466).
func TestFactory_FailedStartKeepsEmbeddedServerWhoseStartupCleanupFailed(t *testing.T) {
	cfg := TestConfig(t)
	require.True(t, cfg.IsEmbedded())
	startErr := errors.New("listener bind failed")
	shutdownErr := errors.New("listener still bound")
	shutdowns, _ := failEmbeddedStart(t, startErr, shutdownErr, 3)
	srv, err := NewEmbeddedServer(cfg, logging.DefaultLogger())
	require.NoError(t, err)
	f := &Factory{config: cfg, logger: logging.DefaultLogger(), embeddedServer: srv, client: &Client{}}

	err = f.Start(context.Background())
	require.ErrorIs(t, err, startErr, "the start error was lost")
	require.ErrorIs(t, err, shutdownErr, "the failed server shutdown was discarded")
	assert.Equal(t, 2, *shutdowns, "the failed factory Start did not shut the held server down again")
	assert.False(t, f.IsClosed())
	require.ErrorIs(t, f.Start(context.Background()), ErrFactoryClosed{}, "a factory holding a server restarted")

	require.ErrorIs(t, f.Stop(context.Background()), shutdownErr, "Stop hid the failing shutdown")
	assert.Equal(t, 3, *shutdowns)
	assert.False(t, f.IsClosed())
	require.NoError(t, f.Stop(context.Background()))
	assert.Equal(t, 4, *shutdowns)
	assert.True(t, f.IsClosed())
	assert.False(t, srv.holdsServer())
}

// TestFactory_StartAgainAfterStartupCleanupSucceededLate checks that a
// factory whose embedded server failed to start, whose first shutdown of
// that server failed and whose rollback then shut it down, can start
// again: the rollback closed the embedded server, so the factory puts a
// fresh one in place and the next Start builds a new server rather than
// answering ErrServerClosed for ever (#3481).
func TestFactory_StartAgainAfterStartupCleanupSucceededLate(t *testing.T) {
	cfg := TestConfig(t)
	require.True(t, cfg.IsEmbedded())
	startErr := errors.New("listener bind failed")
	shutdownErr := errors.New("listener still bound")
	shutdowns, built := failEmbeddedStart(t, startErr, shutdownErr, 1)
	srv, err := NewEmbeddedServer(cfg, logging.DefaultLogger())
	require.NoError(t, err)
	f := &Factory{config: cfg, logger: logging.DefaultLogger(), embeddedServer: srv, client: &Client{}}

	err = f.Start(context.Background())
	require.ErrorIs(t, err, startErr, "the start error was lost")
	require.ErrorIs(t, err, shutdownErr, "the failed start-up cleanup was discarded")
	assert.Equal(t, 2, *shutdowns, "the rollback did not shut the held server down again")
	assert.False(t, f.IsClosed())
	assert.False(t, srv.holdsServer())

	err = f.Start(context.Background())
	require.NotErrorIs(t, err, ErrServerClosed{}, "a factory left open cannot start its embedded server again")
	require.NotErrorIs(t, err, ErrFactoryClosed{})
	require.ErrorIs(t, err, startErr, "the second Start did not try the server again")
	assert.Equal(t, 2, *built, "the second Start did not build a fresh server")
	assert.Equal(t, 3, *shutdowns, "the second failed start was not shut down")
	assert.False(t, f.IsClosed())
}

// TestFactory_StartAgainAfterFailurePastClientStartup checks that a factory
// whose Start failed after its embedded server and client came up can start
// again: the rollback stopped both, so both are renewed, and the next Start
// serves requests through the same client handle instead of answering
// ErrServerClosed (#3556).
func TestFactory_StartAgainAfterFailurePastClientStartup(t *testing.T) {
	ctx := context.Background()
	f, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	client := f.Client()

	adoptErr := errors.New("data store unavailable")
	original := openDataStore
	t.Cleanup(func() { openDataStore = original })
	openDataStore = func(quicbaassdk.Client) (quicbaassdk.QRDBKVStore, error) {
		assert.True(t, client.IsStarted(), "the start did not reach past the client")
		return nil, adoptErr
	}
	require.ErrorIs(t, f.Start(ctx), adoptErr)
	assert.False(t, f.IsClosed())
	assert.False(t, client.IsStarted(), "the rollback left the client running")
	assert.False(t, client.IsClosed(), "the rollback left the client closed for good")
	assert.Nil(t, client.Service(), "the client kept the stopped server's service")

	openDataStore = original
	require.NoError(t, f.Start(ctx), "a factory left open could not start again")
	t.Cleanup(func() { assert.NoError(t, f.Stop(context.Background())) })
	assert.True(t, f.IsStarted())
	assert.Same(t, client, f.Client())
	assert.True(t, client.IsStarted())
	assert.Same(t, f.EmbeddedServer().Service(), client.Service(), "the client does not serve the new embedded server")
	_, _, err = client.List(ctx, "restart-probe", 1, "", 0)
	require.NoError(t, err, "the restarted factory's client does not serve requests")
}

// TestFactory_StartOnRunningFactoryKeepsServerAndDAOs checks that a repeated
// Start leaves a running factory alone: it does not open the datastore again,
// so no failure there can stop the server under the DAOs already handed out
// (#3668).
func TestFactory_StartOnRunningFactoryKeepsServerAndDAOs(t *testing.T) {
	ctx := context.Background()
	f, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, f.Start(ctx))
	t.Cleanup(func() { assert.NoError(t, f.Stop(context.Background())) })
	users, err := f.UserDAO()
	require.NoError(t, err)
	storage, service := f.Storage(), f.EmbeddedServer().Service()

	original := openDataStore
	t.Cleanup(func() { openDataStore = original })
	opened := 0
	openDataStore = func(quicbaassdk.Client) (quicbaassdk.QRDBKVStore, error) {
		opened++
		return nil, errors.New("data store unavailable")
	}
	require.NoError(t, f.Start(ctx), "a repeated Start failed on a running factory")
	assert.Zero(t, opened, "a repeated Start opened the datastore again")
	assert.True(t, f.IsStarted())
	assert.Same(t, storage, f.Storage())
	assert.Same(t, service, f.EmbeddedServer().Service())
	again, err := f.UserDAO()
	require.NoError(t, err)
	assert.Same(t, users, again)
	require.NoError(t, users.Save(ctx, entities.NewUser("repeated-start@example.com")))
}

// TestFactory_StartAfterFailedRestartRebuildsDAOs checks that a factory whose
// storage went down, and whose next Start failed and stopped the server, does
// not hand out the DAOs of the old datastore once a later Start succeeds
// (#3668).
func TestFactory_StartAfterFailedRestartRebuildsDAOs(t *testing.T) {
	ctx := context.Background()
	f, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, f.Start(ctx))
	getters := map[string]func() (any, error){
		"UserDAO":          func() (any, error) { return f.UserDAO() },
		"RegistrationDAO":  func() (any, error) { return f.RegistrationDAO() },
		"InvitationDAO":    func() (any, error) { return f.InvitationDAO() },
		"WebAuthnDAO":      func() (any, error) { return f.WebAuthnDAO() },
		"DeviceDAO":        func() (any, error) { return f.DeviceDAO() },
		"DeviceProfileDAO": func() (any, error) { return f.DeviceProfileDAO() },
		"ZoneDAO":          func() (any, error) { return f.ZoneDAO() },
	}
	before := map[string]any{}
	for name, get := range getters {
		before[name], err = get()
		require.NoError(t, err, name)
	}
	require.NoError(t, f.Storage().Stop(ctx))

	adoptErr := errors.New("data store unavailable")
	original := openDataStore
	t.Cleanup(func() { openDataStore = original })
	openDataStore = func(quicbaassdk.Client) (quicbaassdk.QRDBKVStore, error) { return nil, adoptErr }
	require.ErrorIs(t, f.Start(ctx), adoptErr)

	openDataStore = original
	require.NoError(t, f.Start(ctx))
	t.Cleanup(func() { assert.NoError(t, f.Stop(context.Background())) })
	for name, get := range getters {
		after, err := get()
		require.NoError(t, err, name)
		assert.NotSame(t, before[name], after, "%s still answers from the old datastore", name)
	}
	users, err := f.UserDAO()
	require.NoError(t, err)
	require.NoError(t, users.Save(ctx, entities.NewUser("restarted@example.com")))
}
