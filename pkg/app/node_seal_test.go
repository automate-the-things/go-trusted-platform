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

package app

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"

	quicbaasserver "github.com/jeremyhahn/go-quicbaas/pkg/server"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/barrier"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// sealApp is an App with a built-in node and no secret of its own, on an
// empty data directory, with the factories replaced by fakes.
func sealApp(t *testing.T, strategy string, newFactory func(a *App) (datastore.LifecycleFactory, error)) *App {
	t.Helper()
	a := &App{
		Logger:         logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, io.Discard),
		QuicBaaSConfig: &quicbaas.Config{DataDir: t.TempDir(), SPIFFETrustDomain: "node.test"},
		BarrierConfig:  &barrier.Config{SealStrategy: strategy},
	}
	original := newStoresFactoryFn
	newStoresFactoryFn = newFactory
	t.Cleanup(func() { newStoresFactoryFn = original })
	return a
}

// fakeSealTPM makes the TPM check answer err.
func fakeSealTPM(t *testing.T, err error) {
	t.Helper()
	original := checkSealTPMFn
	checkSealTPMFn = func(*App) error { return err }
	t.Cleanup(func() { checkSealTPMFn = original })
}

// nodeGateFake hands over one fresh random secret per call and records the
// order of events.
type nodeGateFake struct {
	events  []string
	setUp   []bool
	secrets []*secure.Secret
	results []error
	refuse  error
}

func (g *nodeGateFake) Secret(setUp bool) (*secure.Secret, error) {
	g.events = append(g.events, "asked")
	g.setUp = append(g.setUp, setUp)
	if g.refuse != nil {
		return nil, g.refuse
	}
	secret, err := secure.NewSecret([]byte(rand.Text()))
	g.secrets = append(g.secrets, secret)
	return secret, err
}

func (g *nodeGateFake) Started(err error) {
	g.events = append(g.events, "started")
	g.results = append(g.results, err)
}

// startErrFactory fails its Start with err.
type startErrFactory struct {
	lifecycleFactoryStub
	err error
}

func (f *startErrFactory) Start(context.Context) error { return f.err }

func TestStartDAOFactory_AsksBeforeTheNodeIsBuilt(t *testing.T) {
	gate := &nodeGateFake{}
	a := sealApp(t, barrier.SealStrategyPassphrase, func(a *App) (datastore.LifecycleFactory, error) {
		gate.events = append(gate.events, "built")
		secret, err := a.QuicBaaSConfig.SealSecret()
		require.NoError(t, err)
		assert.Same(t, gate.secrets[len(gate.secrets)-1], secret)
		_, err = a.QuicBaaSConfig.SealSecret()
		var required *quicbaas.ErrSealSecretRequired
		require.ErrorAs(t, err, &required, "the secret was handed over twice")
		return &lifecycleFactoryStub{}, nil
	})
	a.NodeGate = gate

	_, err := a.startDAOFactory()
	require.NoError(t, err)
	assert.Equal(t, []string{"asked", "built", "started"}, gate.events)
	assert.Equal(t, []bool{false}, gate.setUp)
	assert.Equal(t, []error{nil}, gate.results)
	assert.Nil(t, a.QuicBaaSConfig.SealSecret, "the configuration still hands the secret out")
	_, err = gate.secrets[0].Open()
	require.Error(t, err, "the secret is not destroyed")
}

// A refused secret is reported and another is asked for; the second start
// gets the second secret.
func TestStartDAOFactory_RefusedSecretAsksAgain(t *testing.T) {
	gate := &nodeGateFake{}
	refused := &quicbaasserver.EmbeddedSealedBootError{Cause: errors.New("wrong passphrase")}
	starts := 0
	a := sealApp(t, barrier.SealStrategyPassphrase, func(*App) (datastore.LifecycleFactory, error) {
		starts++
		if starts == 1 {
			return &startErrFactory{err: refused}, nil
		}
		return &lifecycleFactoryStub{}, nil
	})
	a.NodeGate = gate

	_, err := a.startDAOFactory()
	require.NoError(t, err)
	assert.Equal(t, []string{"asked", "started", "asked", "started"}, gate.events)
	require.ErrorIs(t, gate.results[0], refused)
	require.NoError(t, gate.results[1])
	for i, secret := range gate.secrets {
		_, err := secret.Open()
		require.Errorf(t, err, "secret %d is not destroyed", i)
	}
}

// Any other failure, and a gate that ends without a secret, end the start.
func TestStartDAOFactory_OtherFailuresEndTheStart(t *testing.T) {
	t.Run("the node fails for another reason", func(t *testing.T) {
		gate := &nodeGateFake{}
		a := sealApp(t, barrier.SealStrategyPassphrase, func(*App) (datastore.LifecycleFactory, error) {
			return &startErrFactory{err: errStartFailed}, nil
		})
		a.NodeGate = gate
		_, err := a.startDAOFactory()
		require.ErrorIs(t, err, errStartFailed)
		assert.Equal(t, []string{"asked", "started"}, gate.events)
	})
	t.Run("the refused node does not shut down", func(t *testing.T) {
		gate := &nodeGateFake{}
		a := sealApp(t, barrier.SealStrategyPassphrase, func(*App) (datastore.LifecycleFactory, error) {
			return &refusedStuckFactory{stopFailingFactory{failStops: 1}}, nil
		})
		a.NodeGate = gate
		_, err := a.startDAOFactory()
		require.ErrorIs(t, err, errStopFailed)
		assert.Equal(t, []string{"asked", "started"}, gate.events, "a second node was started beside the first")
	})
	t.Run("the gate ends", func(t *testing.T) {
		stopped := errors.New("gate stopped")
		a := sealApp(t, barrier.SealStrategyPassphrase, func(*App) (datastore.LifecycleFactory, error) {
			t.Error("the node was built without a secret")
			return nil, errStartFailed
		})
		a.NodeGate = &nodeGateFake{refuse: stopped}
		_, err := a.startDAOFactory()
		require.ErrorIs(t, err, stopped)
	})
}

// refusedStuckFactory refuses the secret and then fails to shut down.
type refusedStuckFactory struct{ stopFailingFactory }

func (f *refusedStuckFactory) Start(context.Context) error {
	return &quicbaasserver.EmbeddedSealedBootError{Cause: errStartFailed}
}

// A node that opens by itself, or stores no secrets, asks nobody.
func TestStartDAOFactory_AsksNobodyWithoutAPassphrase(t *testing.T) {
	for name, strategy := range map[string]string{
		"auto with a TPM": barrier.SealStrategyAuto,
		"tpm2":            barrier.SealStrategyTPM2,
		"pkcs11":          barrier.SealStrategyPKCS11,
		"none":            barrier.SealStrategyNone,
	} {
		t.Run(name, func(t *testing.T) {
			fakeSealTPM(t, nil)
			gate := &nodeGateFake{}
			a := sealApp(t, strategy, func(a *App) (datastore.LifecycleFactory, error) {
				assert.Nil(t, a.QuicBaaSConfig.SealSecret)
				return &lifecycleFactoryStub{}, nil
			})
			a.NodeGate = gate
			_, err := a.startDAOFactory()
			require.NoError(t, err)
			assert.Empty(t, gate.events)
		})
	}
}

func TestPrepareNodeSeal_Strategies(t *testing.T) {
	noTPM := &ErrSealTPMUnsuitable{Reason: "no TPM is found"}
	for name, tc := range map[string]struct {
		section *barrier.Config
		tpm     error
		want    string
		checked bool
	}{
		"no section, TPM":    {nil, nil, barrier.SealStrategyTPM2, true},
		"no section, no TPM": {nil, noTPM, barrier.SealStrategyPassphrase, false},
		"auto, TPM":          {&barrier.Config{SealStrategy: barrier.SealStrategyAuto}, nil, barrier.SealStrategyTPM2, true},
		"software":           {&barrier.Config{SealStrategy: barrier.SealStrategySoftware}, nil, barrier.SealStrategyPassphrase, false},
		"none":               {&barrier.Config{SealStrategy: barrier.SealStrategyNone}, nil, barrier.SealStrategyNone, false},
	} {
		t.Run(name, func(t *testing.T) {
			fakeSealTPM(t, tc.tpm)
			a := sealApp(t, "", nil)
			a.BarrierConfig = tc.section
			a.TPMConfig.PlatformPCR, a.TPMConfig.PlatformPCRBank = 15, "sha256"
			plan, err := a.prepareNodeSeal()
			require.NoError(t, err)
			assert.Equal(t, tc.want, plan.Strategy)
			assert.Equal(t, tc.want, a.QuicBaaSConfig.BarrierSealStrategy)
			assert.Equal(t, tc.checked, a.QuicBaaSConfig.SealTPMChecked)
			assert.Equal(t, uint(15), a.QuicBaaSConfig.TPMPlatformPCR)
			assert.Equal(t, "sha256", a.QuicBaaSConfig.TPMPlatformPCRBank)
		})
	}
}

// A named tpm2 never falls back to the passphrase, and shamir is refused by
// its name. Neither builds a node.
func TestStartDAOFactory_RefusesWhatItCannotSeal(t *testing.T) {
	built := func(*App) (datastore.LifecycleFactory, error) {
		t.Error("the node was built")
		return nil, errStartFailed
	}
	noTPM := &ErrSealTPMUnsuitable{Reason: "no TPM is found"}
	fakeSealTPM(t, noTPM)

	_, err := sealApp(t, barrier.SealStrategyTPM2, built).startDAOFactory()
	var unusable *quicbaas.ErrSealTPMUnusable
	require.ErrorAs(t, err, &unusable)
	require.ErrorIs(t, err, noTPM)

	_, err = sealApp(t, barrier.SealStrategyShamir, built).startDAOFactory()
	var unavailable *quicbaas.ErrSealStrategyUnavailable
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, barrier.SealStrategyShamir, unavailable.Strategy)
}

// Without a gate nobody can hand the secret over: the real node does not
// start.
func TestStartDAOFactory_NoGateFailsClosed(t *testing.T) {
	a := sealApp(t, barrier.SealStrategyPassphrase, newStoresFactoryFn)
	_, err := a.startDAOFactory()
	var required *quicbaas.ErrSealSecretRequired
	require.ErrorAs(t, err, &required)
}

// silentTPMSocket returns a software TPM's socket that answers no command.
func silentTPMSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "tpm-")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
	socket := filepath.Join(dir, "tpm.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, listener.Close()) })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return socket
}

// The check refuses a TPM that cannot hold the platform policy, and never
// names it to the node.
func TestCheckSealTPM_Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		setup  func(a *App)
		reason string
	}{
		"no register": {func(*App) {}, "tpm.platform-pcr names no register of its own"},
		"no device": {func(a *App) {
			a.TPMConfig.PlatformPCR, a.TPMConfig.Device = 16, t.TempDir()+"/missing"
		}, "no TPM is found"},
		"simulator": {func(a *App) {
			a.TPMConfig.PlatformPCR, a.TPMConfig.UseSimulator = 16, true
		}, "a simulated TPM keeps no key across a restart"},
		// The platform's storage is on the node, so it is not there yet.
		"silent device": {func(a *App) {
			require.Nil(t, a.Storage)
			a.TPMConfig.PlatformPCR, a.TPMConfig.Device = 16, silentTPMSocket(t)
		}, "the TPM cannot be opened with its keys"},
	} {
		t.Run(name, func(t *testing.T) {
			a := sealApp(t, "", nil)
			tc.setup(a)
			var unsuitable *ErrSealTPMUnsuitable
			require.ErrorAs(t, a.checkSealTPM(), &unsuitable)
			assert.Equal(t, tc.reason, unsuitable.Reason)
			assert.Empty(t, a.QuicBaaSConfig.TPMDevice)
		})
	}
}
