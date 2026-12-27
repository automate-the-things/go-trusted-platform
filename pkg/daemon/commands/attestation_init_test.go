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

package commands

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/channelbind"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/manifest"
	attestationsvc "github.com/jeremyhahn/go-trusted-platform/pkg/attestation/service"
	attestationstore "github.com/jeremyhahn/go-trusted-platform/pkg/attestation/store"
	storagequicbaas "github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestWireAttestationOnConfig_SetsBackend proves the helper both run paths
// call leaves the daemon config with a real attestation backend (#544):
// the gRPC server daemon.New builds from it answers from the store rather
// than with the FailedPrecondition stub.
func TestWireAttestationOnConfig_SetsBackend(t *testing.T) {
	a := &app.App{PlatformDir: t.TempDir()}
	cfg := daemon.DefaultConfig()

	w := wireAttestationOnConfig(context.Background(), newTestLogger(), a, cfg)
	t.Cleanup(w.Stop)

	require.NotNil(t, w.Services)
	require.NotNil(t, cfg.AttestationService, "the daemon config must carry the attestation backend")
	assert.Same(t, w.Services.Service, cfg.AttestationService)

	server := daemon.NewAttestationServiceServer(cfg.AttestationService, slog.Default())
	_, err := server.GetManifest(context.Background(), &platformv1.GetManifestRequest{Id: "absent"})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err), "a configured backend answers from its store, not with the stub")
}

// TestWireAttestationOnConfig_WithoutTPM proves a node with no TPM still
// gets the backend, and that quote production answers the documented
// ErrTPMSessionNotConfigured (#387) instead of the unconfigured stub.
func TestWireAttestationOnConfig_WithoutTPM(t *testing.T) {
	a := &app.App{PlatformDir: t.TempDir()}
	cfg := daemon.DefaultConfig()

	w := wireAttestationOnConfig(context.Background(), newTestLogger(), a, cfg)
	t.Cleanup(w.Stop)
	require.NotNil(t, cfg.AttestationService)

	_, err := w.Services.Service.CollectHostAttestation(context.Background(), &daemon.QuoteConfig{}, []byte("nonce"))
	var notConfigured attestationsvc.ErrTPMSessionNotConfigured
	require.ErrorAs(t, err, &notConfigured)

	server := daemon.NewAttestationServiceServer(cfg.AttestationService, slog.Default())
	// A request over a real TLS connection, so the refusal under test is the
	// TPM session's, not the channel binding's (#482).
	restCtx := channelbind.WithConnectionTLS(context.Background(), channelbind.TransportREST, testutil.ServerConnectionState(t))
	_, err = server.CollectHostAttestation(restCtx,
		&platformv1.CollectHostAttestationRequest{Nonce: []byte("nonce")})
	require.Error(t, err)
	assert.NotEqual(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), "TPM session")
}

// TestWireAttestationOnConfig_StoreUnavailable proves an unopenable store
// is non-fatal and leaves the config without a backend, so the daemon
// serves the documented FailedPrecondition surface.
func TestWireAttestationOnConfig_StoreUnavailable(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "platform")
	require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o600))
	cfg := daemon.DefaultConfig()

	w := wireAttestationOnConfig(context.Background(), newTestLogger(), &app.App{PlatformDir: notADir}, cfg)
	t.Cleanup(w.Stop)

	assert.Nil(t, w.Services)
	assert.Nil(t, cfg.AttestationService)
	server := daemon.NewAttestationServiceServer(cfg.AttestationService, slog.Default())
	_, err := server.GetManifest(context.Background(), &platformv1.GetManifestRequest{Id: "absent"})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestWireAttestationOnConfig_NilInputs(t *testing.T) {
	w := wireAttestationOnConfig(context.Background(), newTestLogger(), nil, daemon.DefaultConfig())
	require.NotNil(t, w)
	assert.Nil(t, w.Services)

	w = wireAttestationOnConfig(context.Background(), newTestLogger(), &app.App{PlatformDir: t.TempDir()}, nil)
	require.NotNil(t, w)
	assert.Nil(t, w.Services)
}

func TestInitAttestationServices_Works(t *testing.T) {
	svcs, err := initAttestationServices(newTestLogger(), &app.App{PlatformDir: t.TempDir()})
	require.NoError(t, err)
	require.NotNil(t, svcs)
	assert.NotNil(t, svcs.Service)
	assert.NotNil(t, svcs.GRPC)
}

// TestOpenAttestationStore_PicksBackend: without shared storage the daemon
// keeps the node-local FileStore; with it, the daemon serves the DAO store,
// so a second node on the same backend reads the same records (#2425). No
// node-local files are imported.
func TestOpenAttestationStore_PicksBackend(t *testing.T) {
	t.Run("no shared storage keeps the file store", func(t *testing.T) {
		st, err := openAttestationStore(newTestLogger(), t.TempDir(), nil)
		require.NoError(t, err)
		_, ok := st.(*attestationstore.FileStore)
		assert.True(t, ok, "store = %T, want *FileStore", st)
	})

	t.Run("shared storage serves the DAO store", func(t *testing.T) {
		mock := storagequicbaas.NewMockStorage()
		require.NoError(t, mock.Start(context.Background()))

		st, err := openAttestationStore(newTestLogger(), t.TempDir(), mock)
		require.NoError(t, err)
		_, ok := st.(*attestationstore.DAOStore)
		require.True(t, ok, "store = %T, want *DAOStore", st)
		require.NoError(t, st.PutEvent(&attestationstore.Event{
			ID:        "evt-1",
			Kind:      attestationstore.EventKindManifestCaptured,
			HostID:    "host-a",
			Timestamp: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC),
		}))

		// A second node on the same backend reads the first node's event.
		other, err := openAttestationStore(newTestLogger(), t.TempDir(), mock)
		require.NoError(t, err)
		events, err := other.ListEvents(attestationstore.EventFilter{HostID: "host-a"})
		require.NoError(t, err)
		require.Len(t, events, 1)
		assert.Equal(t, "evt-1", events[0].ID)
	})
}

// TestAttestationSharedStorage_UnstartedFactoryWarns pins the node-local
// fallback: a QuicBaaS factory whose storage was never started yields no
// shared storage, so the daemon serves the FileStore, and it says so in a
// Warn instead of silently splitting HA nodes onto local files.
func TestAttestationSharedStorage_UnstartedFactoryFails(t *testing.T) {
	t.Run("no QuicBaaS factory picks the file store", func(t *testing.T) {
		shared, err := attestationStorageFromFactory(nil)
		require.NoError(t, err)
		assert.Nil(t, shared)

		st, err := openAttestationBackend(newTestLogger(), t.TempDir(), nil)
		require.NoError(t, err)
		_, ok := st.(*attestationstore.FileStore)
		assert.True(t, ok, "store = %T, want *FileStore", st)
	})

	t.Run("another factory type picks the file store", func(t *testing.T) {
		var other datastore.Factory = otherDAOFactory{}
		shared, err := attestationStorageFromFactory(other)
		require.NoError(t, err)
		assert.Nil(t, shared)

		svcs, err := initAttestationServicesWith(newTestLogger(), &app.App{PlatformDir: t.TempDir()}, other)
		require.NoError(t, err)
		_, ok := svcs.Service.Store().(*attestationstore.FileStore)
		assert.True(t, ok, "store = %T, want *FileStore", svcs.Service.Store())
	})

	t.Run("unstarted QuicBaaS factory fails attestation init", func(t *testing.T) {
		shared, err := attestationStorageFromFactory(&storagequicbaas.Factory{})
		assert.Nil(t, shared)
		var notStarted ErrAttestationSharedStorageNotStarted
		require.ErrorAs(t, err, &notStarted)

		dir := t.TempDir()
		svcs, err := initAttestationServicesWith(newTestLogger(), &app.App{PlatformDir: dir}, &storagequicbaas.Factory{})
		assert.Nil(t, svcs)
		var unavailable ErrAttestationStoreUnavailable
		require.ErrorAs(t, err, &unavailable)
		assert.Equal(t, filepath.Join(dir, "attestation"), unavailable.Root)
		require.ErrorAs(t, err, &notStarted)

		// No node-local FileStore was opened.
		_, statErr := os.Stat(filepath.Join(dir, "attestation"))
		assert.True(t, errors.Is(statErr, os.ErrNotExist), "attestation dir exists: %v", statErr)
	})
}

// otherDAOFactory is a datastore.Factory that is not a QuicBaaS factory.
type otherDAOFactory struct{ datastore.Factory }

// writeSeedManifest writes a valid <id>.json HostManifest into a fresh
// directory and returns the directory.
func writeSeedManifest(t *testing.T, id string) string {
	t.Helper()
	dir := t.TempDir()
	body, err := json.Marshal(&manifest.HostManifest{ID: id, HostID: "host-a", Version: manifest.HostManifestVersion})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, id+".json"), body, 0o600))
	return dir
}

func TestInitAttestationServices_StoreErrors(t *testing.T) {
	t.Run("no platform directory", func(t *testing.T) {
		for _, a := range []*app.App{nil, {}} {
			svcs, err := initAttestationServices(newTestLogger(), a)
			assert.Nil(t, svcs)
			var unavailable ErrAttestationStoreUnavailable
			require.ErrorAs(t, err, &unavailable)
			assert.Empty(t, unavailable.Root)
			assert.ErrorIs(t, err, ErrAttestationPlatformDirUnset{})
			assert.Equal(t, "attestation: store unavailable: attestation: no platform directory is configured", err.Error())
		}
	})
	t.Run("store root cannot be created", func(t *testing.T) {
		notADir := filepath.Join(t.TempDir(), "platform")
		require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o600))

		svcs, err := initAttestationServices(newTestLogger(), &app.App{PlatformDir: notADir})
		assert.Nil(t, svcs)
		var unavailable ErrAttestationStoreUnavailable
		require.ErrorAs(t, err, &unavailable)
		root := filepath.Join(notADir, "attestation")
		assert.Equal(t, root, unavailable.Root)
		require.Error(t, errors.Unwrap(err))
		assert.Contains(t, err.Error(), "attestation: store "+root+" unavailable: ")
	})
}

func TestAttestationWiringStop(t *testing.T) {
	stopped := false
	(&attestationWiring{stop: func() { stopped = true }}).Stop()
	assert.True(t, stopped)

	assert.NotPanics(t, func() {
		var nilWiring *attestationWiring
		nilWiring.Stop()
		(&attestationWiring{}).Stop()
	})
}

// TestRunPaths_ShareAttestationAndRegistryWiring pins #544 at the source:
// both run paths build the attestation backend and the registry through
// the same helpers, so neither path can again serve them from a stub.
// runDaemonOnly blocks on a signal and binds listeners, so it cannot be
// exercised as a unit; see TestRunDaemonOnly_InvokesBarrierGate.
func TestRunPaths_ShareAttestationAndRegistryWiring(t *testing.T) {
	for _, fn := range []string{"runDaemonOnly", "runWithWebservices"} {
		for _, helper := range []string{"wireAttestationOnConfig", "initRegistryServiceOnConfig"} {
			assert.Truef(t, functionCallsHelper(t, fn, helper), "%s does not call %s", fn, helper)
		}
	}
}
