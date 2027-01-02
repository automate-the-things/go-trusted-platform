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
	"bytes"
	"context"
	"log/slog"
	"os"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure"

	"github.com/jeremyhahn/go-trusted-platform/pkg/barrier"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

// This file prepares the seal of the node platformd builds in. The strategy is
// resolved, and the operator's secret asked for, before the node is built.

// sealProbeBytes is the size of the random value the TPM check seals: the size
// of a root key.
const sealProbeBytes = 32

// NodeGate asks the operator for the secret of a built-in node that is sealed
// with a passphrase. It runs before the node is built.
type NodeGate interface {
	// Secret waits for the operator's secret. setUp says that an earlier
	// start finished setting the node up, so the operator unseals it instead
	// of initializing it. The caller owns the secret and destroys it.
	Secret(setUp bool) (*secure.Secret, error)
	// Started tells the gate how the start with the last secret ended. After
	// an error that quicbaas.IsSealRefused names, Secret is called again.
	Started(err error)
}

// ErrSealTPMUnsuitable says why the platform's TPM cannot seal the built-in
// node to the platform policy.
type ErrSealTPMUnsuitable struct {
	Reason string
	Cause  error
}

// Error describes the reason and its cause.
func (e *ErrSealTPMUnsuitable) Error() string {
	if e.Cause == nil {
		return e.Reason
	}
	return e.Reason + ": " + e.Cause.Error()
}

// Unwrap returns the cause.
func (e *ErrSealTPMUnsuitable) Unwrap() error { return e.Cause }

// checkSealTPMFn checks the platform's TPM for the seal; a test replaces it.
var checkSealTPMFn = (*App).checkSealTPM

// hasBuiltInNode reports whether this process runs its datastore node itself.
func (app *App) hasBuiltInNode() bool {
	return app.QuicBaaSConfig != nil && app.QuicBaaSConfig.Transport == quicbaas.TransportEmbedded
}

// prepareNodeSeal resolves how the built-in node is sealed and writes the
// resolved strategy into the datastore configuration. A strategy the node
// cannot be sealed with ends the start with a typed error.
func (app *App) prepareNodeSeal() (quicbaas.SealPlan, error) {
	app.mirrorBarrierSealStrategy()
	app.mirrorTPMDevice()

	cfg := app.QuicBaaSConfig
	cfg.SealTPMChecked = false
	plan, err := cfg.ResolveSeal(func() error { return checkSealTPMFn(app) })
	if err != nil {
		return quicbaas.SealPlan{}, err
	}
	cfg.BarrierSealStrategy = plan.Strategy
	cfg.SealTPMChecked = plan.Strategy == barrier.SealStrategyTPM2

	app.Logger.Info("The built-in node's seal is resolved", slog.String("strategy", plan.Strategy))
	if plan.TPMRefused != nil {
		app.Logger.Info("The TPM does not seal the built-in node, the operator's passphrase does",
			slog.String("reason", plan.TPMRefused.Error()))
	}
	if plan.Strategy == barrier.SealStrategyNone {
		app.Logger.Warn("barrier.seal_strategy is none: the built-in node is not sealed and refuses to store secrets")
	}
	return plan, nil
}

// startDAOFactory builds and starts the datastore factory. For the built-in
// node it resolves the seal first, and a node sealed with a passphrase is not
// built before the gate handed the operator's secret over. A refused secret is
// reported to the gate, which asks again.
func (app *App) startDAOFactory() (datastore.LifecycleFactory, error) {
	cfg := app.QuicBaaSConfig
	if !app.hasBuiltInNode() {
		return app.startDAOFactoryOnce()
	}
	plan, err := app.prepareNodeSeal()
	if err != nil {
		return nil, err
	}
	if !plan.NeedsSecret() || cfg.SealSecret != nil || app.NodeGate == nil {
		return app.startDAOFactoryOnce()
	}
	for {
		secret, err := app.NodeGate.Secret(plan.Completed)
		if err != nil {
			return nil, err
		}
		factory, err := app.startWithSecret(secret)
		app.NodeGate.Started(err)
		if err == nil {
			return factory, nil
		}
		// A factory that did not shut down is held: no second node may
		// open the same data directory beside it.
		if app.heldStores.factory || !quicbaas.IsSealRefused(err) {
			return nil, err
		}
		app.Logger.Warn("The built-in node refused the operator's secret, waiting for another")
	}
}

// startWithSecret starts the built-in node with the operator's secret, which
// is handed over once and destroyed whatever the outcome.
func (app *App) startWithSecret(secret *secure.Secret) (datastore.LifecycleFactory, error) {
	handed := false
	app.QuicBaaSConfig.SealSecret = func() (*secure.Secret, error) {
		if handed {
			return nil, &quicbaas.ErrSealSecretRequired{}
		}
		handed = true
		return secret, nil
	}
	defer func() {
		app.QuicBaaSConfig.SealSecret = nil
		secret.Destroy()
	}()
	return app.startDAOFactoryOnce()
}

// startDAOFactoryOnce builds the factory and starts it.
//
// The budget is the configured startup budget, NOT an arbitrary 30s (#270).
// Two reasons it has to be this and not smaller:
//
//  1. It cannot cancel what it appears to bound. The embedded server's Start
//     takes no context: it runs first boot — barrier construction, a TPM open,
//     the system tenant and five roles — synchronously, and only afterwards is
//     this context consulted. So a deadline shorter than that work does not
//     interrupt it; it merely reports the finished, successful startup as a
//     failure.
//  2. Failing here is fatal. On a loaded node first-booting, a 30s deadline
//     killed platformd AFTER the server had come up.
//
// The wait for the operator is outside the budget.
func (app *App) startDAOFactoryOnce() (datastore.LifecycleFactory, error) {
	daoFactory, err := newStoresFactoryFn(app)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to create QuicBaaS factory", Err: err}
	}
	ctx, cancel := context.WithTimeout(context.Background(), app.QuicBaaSConfig.EffectiveStartupTimeout())
	defer cancel()
	if err := daoFactory.Start(ctx); err != nil {
		return nil, &WrappedError{Msg: "failed to start QuicBaaS factory", Err: app.holdFailedFactory(daoFactory, err)}
	}
	app.Logger.Info("Started QuicBaaS factory",
		slog.String("transport", app.QuicBaaSConfig.Transport.String()))
	return daoFactory, nil
}

// checkSealTPM reports whether the TPM that tpm.device names can seal the
// built-in node to the platform policy, and names that TPM to the node when it
// can. It never provisions or clears a TPM: one without its keys is refused.
func (app *App) checkSealTPM() error {
	cfg := app.TPMConfig
	if cfg.PlatformPCR == 0 {
		return &ErrSealTPMUnsuitable{Reason: "tpm.platform-pcr names no register of its own"}
	}
	resolved, err := vtpm.ResolveTPMTarget(&cfg, app.Logger)
	if err != nil {
		return &ErrSealTPMUnsuitable{Reason: "no TPM is found", Cause: err}
	}
	if resolved.Target == vtpm.TPMTargetSimulator {
		return &ErrSealTPMUnsuitable{Reason: "a simulated TPM keeps no key across a restart"}
	}
	cfg.Device = resolved.Device

	// The check seals a value of its own, so its key files stay out of the
	// platform's key store.
	scratch, err := os.MkdirTemp("", "tpm-seal-check-")
	if err != nil {
		return &ErrSealTPMUnsuitable{Reason: "no scratch directory", Cause: err}
	}
	defer func() {
		if rmErr := os.RemoveAll(scratch); rmErr != nil {
			app.Logger.Warn("TPM seal check: scratch directory not removed", slog.String("error", rmErr.Error()))
		}
	}()
	backend, err := newKeyBackend(app.Logger, scratch)
	if err != nil {
		return &ErrSealTPMUnsuitable{Reason: "the scratch directory cannot be used", Cause: err}
	}
	// The platform's object and certificate stores are on the node, which is
	// not built yet, so the TPM is opened without them.
	applyTPMIdentityCNs(&cfg, app.Hostname, app.Logger)
	tpm, err := xkmssdk.NewTPM2(&xkmssdk.TPMParams{
		Backend:      backend,
		Config:       &cfg,
		DebugSecrets: app.DebugSecretsFlag,
		Logger:       app.Logger.Slog(),
	})
	if tpm != nil {
		defer func() {
			if closeErr := tpm.Close(); closeErr != nil {
				app.Logger.Warn("TPM seal check: TPM not closed", slog.String("error", closeErr.Error()))
			}
		}()
	}
	if err != nil {
		return &ErrSealTPMUnsuitable{Reason: "the TPM cannot be opened with its keys", Cause: err}
	}
	if err := trialSeal(tpm); err != nil {
		return err
	}
	app.QuicBaaSConfig.TPMDevice = resolved.Device
	return nil
}

// trialSeal brings the platform policy's register to its measured value, as
// OpenTPM does at every start, and seals and unseals a random value under the
// platform storage key the way the node seals its root key.
func trialSeal(tpm xkmssdk.TrustedPlatformModule) error {
	extended, err := tpm.IsPlatformPCRExtended()
	if err != nil {
		return &ErrSealTPMUnsuitable{Reason: "the platform register cannot be read", Cause: err}
	}
	if !extended {
		if err := tpm.CreatePlatformPolicy(); err != nil {
			return &ErrSealTPMUnsuitable{Reason: "the platform policy cannot be restored", Cause: err}
		}
		if extended, err = tpm.IsPlatformPCRExtended(); err != nil {
			return &ErrSealTPMUnsuitable{Reason: "the platform register cannot be read", Cause: err}
		}
	}
	if !extended {
		return &ErrSealTPMUnsuitable{Reason: "the platform register holds no measurement"}
	}
	probe, err := tpm.RandomBytes(sealProbeBytes)
	if err != nil {
		return &ErrSealTPMUnsuitable{Reason: "the TPM returns no random value", Cause: err}
	}
	sealed, err := tpm.Seal(context.Background(), probe, nil)
	if err != nil {
		return &ErrSealTPMUnsuitable{Reason: "the TPM does not seal to the platform policy", Cause: err}
	}
	opened, err := tpm.Unseal(context.Background(), sealed, nil)
	if err != nil {
		return &ErrSealTPMUnsuitable{Reason: "the TPM does not unseal under the platform policy", Cause: err}
	}
	if !bytes.Equal(probe, opened) {
		return &ErrSealTPMUnsuitable{Reason: "the TPM unsealed another value than it sealed"}
	}
	return nil
}
