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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/jeremyhahn/go-quicbaas/pkg/initmarker"
	quicbaasserver "github.com/jeremyhahn/go-quicbaas/pkg/server"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure"

	"github.com/jeremyhahn/go-trusted-platform/pkg/barrier"
)

// This file decides how the embedded node is sealed. The strategy is decided
// once, at the first start, and recorded in the node's data directory; every
// later start follows the record.

// SealSecretFunc hands over the operator's secret for a node sealed with a
// passphrase. Each call passes ownership of the returned secret: the caller
// destroys it.
type SealSecretFunc func() (*secure.Secret, error)

// ErrSealStrategyUnavailable refuses a barrier strategy the built-in node
// cannot be sealed with. No other strategy takes its place.
type ErrSealStrategyUnavailable struct {
	Strategy  string
	Threshold int
	Shares    int
}

// Error names the refused strategy, with its split when it has one.
func (e *ErrSealStrategyUnavailable) Error() string {
	split := ""
	if e.Threshold > 0 || e.Shares > 0 {
		split = fmt.Sprintf(" split %d of %d", e.Threshold, e.Shares)
	}
	return fmt.Sprintf("barrier.seal_strategy %q%s is not available on the built-in node", e.Strategy, split)
}

// ErrSealStrategyChanged refuses a configured strategy that differs from the
// one the node's data directory was sealed with.
type ErrSealStrategyChanged struct {
	Recorded   string
	Configured string
}

// Error names both strategies.
func (e *ErrSealStrategyChanged) Error() string {
	return fmt.Sprintf("the node is sealed with %q and barrier.seal_strategy names %q: a sealed node keeps its strategy",
		e.Recorded, e.Configured)
}

// ErrStoreNotSealed refuses a data directory that holds a store made before
// the node was sealed. Such a store is made again on a new data directory.
type ErrStoreNotSealed struct {
	DataDir string
}

// Error names the data directory.
func (e *ErrStoreNotSealed) Error() string {
	return fmt.Sprintf("the store in %q was made by a release that did not seal it and cannot be opened: start on a new data directory", e.DataDir)
}

// ErrSealSecretRequired refuses the start of a node sealed with a passphrase
// when nothing hands the operator's secret over.
type ErrSealSecretRequired struct{}

// Error describes the missing secret.
func (e *ErrSealSecretRequired) Error() string {
	return "the node is sealed with a passphrase and no operator secret was handed over"
}

// ErrSealTPMUnusable refuses a node that is to be sealed by the TPM while the
// platform's TPM cannot seal to the platform policy.
type ErrSealTPMUnusable struct {
	Cause error
}

// Error describes why the TPM cannot be used.
func (e *ErrSealTPMUnusable) Error() string {
	if e.Cause == nil {
		return "the TPM cannot seal the node to the platform policy"
	}
	return "the TPM cannot seal the node to the platform policy: " + e.Cause.Error()
}

// Unwrap returns what made the TPM unusable.
func (e *ErrSealTPMUnusable) Unwrap() error { return e.Cause }

// errSealTPMUnchecked is the cause when no caller checked the TPM.
var errSealTPMUnchecked = errors.New("the TPM was not checked before the start")

// ErrSealRecord reports that the node's seal record cannot be read or written.
type ErrSealRecord struct {
	Cause error
}

// Error describes the failure.
func (e *ErrSealRecord) Error() string { return "seal record: " + e.Cause.Error() }

// Unwrap returns the failure.
func (e *ErrSealRecord) Unwrap() error { return e.Cause }

// IsSealRefused reports whether err says that the node did not open with the
// secret it was handed. Nothing of the node runs then, and it can be started
// again with another secret.
func IsSealRefused(err error) bool {
	var refused *quicbaasserver.EmbeddedSealedBootError
	return errors.As(err, &refused)
}

// SealPlan is how the embedded node is sealed at this start.
type SealPlan struct {
	// Strategy is the seal strategy, never auto and never empty.
	Strategy string
	// Completed is true once an earlier start finished setting the node up.
	// Until then a node sealed with a passphrase waits for the operator's
	// first initialization, not for an unseal.
	Completed bool
	// TPMRefused says why auto did not take the TPM, nil when it was taken
	// or not considered.
	TPMRefused error
}

// NeedsSecret reports whether the node opens only with the operator's secret.
func (p SealPlan) NeedsSecret() bool {
	return p.Strategy == barrier.SealStrategyPassphrase
}

// canonicalSealStrategy maps the configured name to the node's: empty is the
// platform default, and software is an alias of passphrase.
func canonicalSealStrategy(strategy string) string {
	switch strategy {
	case "":
		return barrier.DefaultSealStrategy
	case barrier.SealStrategySoftware:
		return barrier.SealStrategyPassphrase
	default:
		return strategy
	}
}

// storeDirs are the directories the node keeps its data and its root key in,
// whatever storage backend and server mode it runs.
var storeDirs = []string{"pebble", "file", "seal", "nodehost"}

// holdsStore reports whether dataDir holds the store of an earlier start.
func holdsStore(dataDir string) (bool, error) {
	for _, name := range storeDirs {
		_, err := os.Stat(filepath.Join(dataDir, name))
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

// ResolveSeal decides how the embedded node is sealed. The record of an
// earlier start holds; without one, auto takes the TPM when checkTPM returns
// nil and the passphrase otherwise, and a named strategy is taken as named. A
// nil checkTPM leaves the TPM out of the choice of auto, and refuses tpm2
// unless SealTPMChecked says the caller checked it already.
func (c *Config) ResolveSeal(checkTPM func() error) (SealPlan, error) {
	configured := canonicalSealStrategy(c.BarrierSealStrategy)
	if configured == barrier.SealStrategyShamir || c.BarrierShamirThreshold > 0 || c.BarrierShamirShares > 0 {
		return SealPlan{}, &ErrSealStrategyUnavailable{
			Strategy:  configured,
			Threshold: c.BarrierShamirThreshold,
			Shares:    c.BarrierShamirShares,
		}
	}

	record, err := initmarker.Read(c.DataDir)
	if err != nil {
		return SealPlan{}, &ErrSealRecord{Cause: err}
	}
	stored, err := holdsStore(c.DataDir)
	if err != nil {
		return SealPlan{}, &ErrSealRecord{Cause: err}
	}
	if stored && record == nil {
		return SealPlan{}, &ErrStoreNotSealed{DataDir: c.DataDir}
	}

	plan := SealPlan{Strategy: configured}
	if record != nil && (stored || !record.CompletedAt.IsZero()) {
		recorded := canonicalSealStrategy(record.BarrierStrategy)
		if configured != barrier.SealStrategyAuto && configured != recorded {
			return SealPlan{}, &ErrSealStrategyChanged{Recorded: recorded, Configured: configured}
		}
		plan.Strategy = recorded
		plan.Completed = !record.CompletedAt.IsZero()
	}

	switch plan.Strategy {
	case barrier.SealStrategyAuto:
		return c.resolveAuto(plan, checkTPM), nil
	case barrier.SealStrategyTPM2:
		if err := c.requireTPM(checkTPM); err != nil {
			return SealPlan{}, &ErrSealTPMUnusable{Cause: err}
		}
	case barrier.SealStrategyPassphrase, barrier.SealStrategyPKCS11, barrier.SealStrategyNone:
	default:
		return SealPlan{}, &ErrSealStrategyUnavailable{Strategy: plan.Strategy}
	}
	return plan, nil
}

// resolveAuto takes the TPM when checkTPM finds it usable, else the
// passphrase.
func (c *Config) resolveAuto(plan SealPlan, checkTPM func() error) SealPlan {
	if checkTPM == nil {
		plan.TPMRefused = errSealTPMUnchecked
	} else {
		plan.TPMRefused = checkTPM()
	}
	plan.Strategy = barrier.SealStrategyTPM2
	if plan.TPMRefused != nil {
		plan.Strategy = barrier.SealStrategyPassphrase
	}
	return plan
}

// requireTPM refuses a tpm2 seal nobody checked: the node would clear a TPM it
// finds without an endorsement key.
func (c *Config) requireTPM(checkTPM func() error) error {
	if checkTPM != nil {
		return checkTPM()
	}
	if !c.SealTPMChecked {
		return errSealTPMUnchecked
	}
	return nil
}

// recordSeal writes the strategy of plan into the data directory before the
// node is built, so an interrupted first start is told apart from a store
// that was never sealed. A completed record is left as it is.
func (c *Config) recordSeal(plan SealPlan) error {
	if plan.Completed {
		return nil
	}
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return &ErrSealRecord{Cause: err}
	}
	if err := initmarker.Write(c.DataDir, &initmarker.Marker{BarrierStrategy: plan.Strategy}); err != nil {
		return &ErrSealRecord{Cause: err}
	}
	return nil
}

// CompleteSealRecord marks the node in dataDir as set up: from now on a node
// sealed with a passphrase is unsealed at a start, not initialized. It changes
// nothing when the record is complete already.
func CompleteSealRecord(dataDir string) error {
	record, err := initmarker.Read(dataDir)
	if err != nil {
		return &ErrSealRecord{Cause: err}
	}
	if record == nil {
		return &ErrSealRecord{Cause: fs.ErrNotExist}
	}
	if !record.CompletedAt.IsZero() {
		return nil
	}
	record.CompletedAt = time.Now().UTC()
	if err := initmarker.Write(dataDir, record); err != nil {
		return &ErrSealRecord{Cause: err}
	}
	return nil
}

// takeSealSecret returns a copy of the operator's secret for the node and
// destroys the secret it was handed. The caller wipes the copy.
func (c *Config) takeSealSecret() ([]byte, error) {
	if c.SealSecret == nil {
		return nil, &ErrSealSecretRequired{}
	}
	secret, err := c.SealSecret()
	if err != nil {
		return nil, err
	}
	if secret == nil {
		return nil, &ErrSealSecretRequired{}
	}
	defer secret.Destroy()
	opened, err := secret.Open()
	if err != nil {
		return nil, err
	}
	defer opened.Destroy()
	return append([]byte(nil), opened.Bytes()...), nil
}
