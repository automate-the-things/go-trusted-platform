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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/pkg/initmarker"
	quicbaasserver "github.com/jeremyhahn/go-quicbaas/pkg/server"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/barrier"
)

var errNoTestTPM = errors.New("no TPM")

func tpmUsable() error   { return nil }
func tpmUnusable() error { return errNoTestTPM }

// completedRecord writes the record of an earlier start that finished.
func completedRecord(t *testing.T, dataDir, strategy string) {
	t.Helper()
	require.NoError(t, initmarker.Write(dataDir, &initmarker.Marker{
		BarrierStrategy: strategy, CompletedAt: time.Now().UTC(),
	}))
}

// auto takes a usable TPM and the passphrase otherwise, and says why it did
// not take the TPM.
func TestResolveSeal_AutoFollowsTheTPM(t *testing.T) {
	for _, configured := range []string{"", barrier.SealStrategyAuto} {
		c := &Config{DataDir: t.TempDir(), BarrierSealStrategy: configured}

		plan, err := c.ResolveSeal(tpmUsable)
		require.NoError(t, err)
		assert.Equal(t, barrier.SealStrategyTPM2, plan.Strategy)
		assert.False(t, plan.NeedsSecret())
		assert.NoError(t, plan.TPMRefused)

		plan, err = c.ResolveSeal(tpmUnusable)
		require.NoError(t, err)
		assert.Equal(t, barrier.SealStrategyPassphrase, plan.Strategy)
		assert.True(t, plan.NeedsSecret())
		assert.ErrorIs(t, plan.TPMRefused, errNoTestTPM)

		plan, err = c.ResolveSeal(nil)
		require.NoError(t, err)
		assert.Equal(t, barrier.SealStrategyPassphrase, plan.Strategy)
	}
}

// The record of the first start holds, whatever the TPM looks like later.
func TestResolveSeal_RecordHolds(t *testing.T) {
	c := &Config{DataDir: t.TempDir()}
	completedRecord(t, c.DataDir, barrier.SealStrategyPassphrase)
	plan, err := c.ResolveSeal(tpmUsable)
	require.NoError(t, err)
	assert.Equal(t, barrier.SealStrategyPassphrase, plan.Strategy)
	assert.True(t, plan.Completed)

	c = &Config{DataDir: t.TempDir()}
	completedRecord(t, c.DataDir, barrier.SealStrategyTPM2)
	_, err = c.ResolveSeal(tpmUnusable)
	var unusable *ErrSealTPMUnusable
	require.ErrorAs(t, err, &unusable, "a node sealed by the TPM does not fall back to a passphrase")
	assert.ErrorIs(t, err, errNoTestTPM)
}

// A named strategy that differs from the record is refused, naming both.
func TestResolveSeal_ChangedStrategyRefused(t *testing.T) {
	c := &Config{DataDir: t.TempDir(), BarrierSealStrategy: barrier.SealStrategyNone}
	completedRecord(t, c.DataDir, barrier.SealStrategyPassphrase)
	_, err := c.ResolveSeal(nil)
	var changed *ErrSealStrategyChanged
	require.ErrorAs(t, err, &changed)
	assert.Equal(t, barrier.SealStrategyPassphrase, changed.Recorded)
	assert.Equal(t, barrier.SealStrategyNone, changed.Configured)

	c.BarrierSealStrategy = barrier.SealStrategySoftware
	_, err = c.ResolveSeal(nil)
	assert.NoError(t, err, "the alias names the recorded strategy")
}

// A first start that ended before the node kept anything is decided again.
func TestResolveSeal_InterruptedFirstStart(t *testing.T) {
	c := &Config{DataDir: t.TempDir()}
	require.NoError(t, c.recordSeal(SealPlan{Strategy: barrier.SealStrategyPassphrase}))
	plan, err := c.ResolveSeal(tpmUsable)
	require.NoError(t, err)
	assert.Equal(t, barrier.SealStrategyTPM2, plan.Strategy)

	require.NoError(t, os.Mkdir(filepath.Join(c.DataDir, "seal"), 0o700))
	plan, err = c.ResolveSeal(tpmUsable)
	require.NoError(t, err)
	assert.Equal(t, barrier.SealStrategyPassphrase, plan.Strategy, "a root key exists: the record holds")
	assert.False(t, plan.Completed)
}

// shamir, and a split of any other strategy, are refused by name.
func TestResolveSeal_SplitRefused(t *testing.T) {
	cases := []*Config{
		{BarrierSealStrategy: barrier.SealStrategyShamir},
		{BarrierSealStrategy: barrier.SealStrategySoftware, BarrierShamirThreshold: 2, BarrierShamirShares: 3},
		{BarrierSealStrategy: barrier.SealStrategyTPM2, BarrierShamirThreshold: 2, BarrierShamirShares: 3},
	}
	for _, c := range cases {
		c.DataDir = t.TempDir()
		_, err := c.ResolveSeal(tpmUsable)
		var unavailable *ErrSealStrategyUnavailable
		require.ErrorAs(t, err, &unavailable)
		assert.Contains(t, err.Error(), canonicalSealStrategy(c.BarrierSealStrategy))
	}

	c := &Config{DataDir: t.TempDir()}
	completedRecord(t, c.DataDir, "unheard-of")
	_, err := c.ResolveSeal(nil)
	var unavailable *ErrSealStrategyUnavailable
	require.ErrorAs(t, err, &unavailable)
}

// An unreadable record refuses the start rather than deciding anew.
func TestResolveSeal_UnreadableRecord(t *testing.T) {
	c := &Config{DataDir: t.TempDir()}
	require.NoError(t, os.WriteFile(initmarker.Path(c.DataDir), []byte("{"), 0o600))
	_, err := c.ResolveSeal(nil)
	var record *ErrSealRecord
	require.ErrorAs(t, err, &record)
	require.ErrorAs(t, CompleteSealRecord(c.DataDir), &record)
	require.ErrorAs(t, CompleteSealRecord(t.TempDir()), &record, "no record to complete")
}

// The node refuses to start where it would not be sealed as decided, and
// leaves no record of a start it refused.
func TestEmbeddedServer_SealRefusals(t *testing.T) {
	t.Run("shamir", func(t *testing.T) {
		c := MemoryTestConfig(t)
		c.BarrierSealStrategy = barrier.SealStrategyShamir
		var unavailable *ErrSealStrategyUnavailable
		require.ErrorAs(t, startOnce(t, c), &unavailable)
		assert.False(t, initmarker.Exists(c.DataDir))
	})
	t.Run("no secret", func(t *testing.T) {
		c := MemoryTestConfig(t)
		c.SealSecret = nil
		var required *ErrSealSecretRequired
		require.ErrorAs(t, startOnce(t, c), &required)
		assert.False(t, initmarker.Exists(c.DataDir))
	})
	t.Run("nil secret", func(t *testing.T) {
		c := MemoryTestConfig(t)
		c.SealSecret = func() (*secure.Secret, error) { return nil, nil }
		var required *ErrSealSecretRequired
		require.ErrorAs(t, startOnce(t, c), &required)
	})
	t.Run("unchecked TPM", func(t *testing.T) {
		c := MemoryTestConfig(t)
		c.BarrierSealStrategy = barrier.SealStrategyTPM2
		var unusable *ErrSealTPMUnusable
		require.ErrorAs(t, startOnce(t, c), &unusable)
	})
	t.Run("store made without a seal", func(t *testing.T) {
		c := TestConfig(t)
		require.NoError(t, os.Mkdir(filepath.Join(c.DataDir, "pebble"), 0o700))
		var old *ErrStoreNotSealed
		require.ErrorAs(t, startOnce(t, c), &old)
		assert.Equal(t, c.DataDir, old.DataDir)
	})
}

// A node sealed with a passphrase opens with that passphrase only. A wrong one
// is refused, names no secret, and the right one opens the node afterwards on
// the same manager.
func TestEmbeddedServer_PassphraseOpensTheNode(t *testing.T) {
	c := TestConfig(t)
	right := c.SealSecret
	require.NoError(t, startOnce(t, c))

	const wrong = "not the secret of this node"
	c.SealSecret = func() (*secure.Secret, error) { return secure.NewSecret([]byte(wrong)) }
	srv, err := NewEmbeddedServer(c, newTestLogger(t))
	require.NoError(t, err)
	err = srv.Start(context.Background())
	var sealed *quicbaasserver.EmbeddedSealedBootError
	require.ErrorAs(t, err, &sealed)
	assert.NotContains(t, err.Error(), wrong)
	assert.False(t, srv.IsStarted())

	c.SealSecret = right
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { assert.NoError(t, srv.Stop(context.Background())) })

	plan, err := c.ResolveSeal(tpmUsable)
	require.NoError(t, err)
	assert.Equal(t, barrier.SealStrategyPassphrase, plan.Strategy)
	assert.False(t, plan.Completed, "the initialization completes the record, not the start")
	require.NoError(t, CompleteSealRecord(c.DataDir))
	require.NoError(t, CompleteSealRecord(c.DataDir))
	plan, err = c.ResolveSeal(nil)
	require.NoError(t, err)
	assert.True(t, plan.Completed)
}

// A node without a seal asks for no secret, and its record is complete after
// the start.
func TestEmbeddedServer_NoneAsksForNoSecret(t *testing.T) {
	c := TestConfig(t)
	c.BarrierSealStrategy = barrier.SealStrategyNone
	c.SealSecret = func() (*secure.Secret, error) {
		t.Error("a node without a seal was handed a secret")
		return nil, errNoTestTPM
	}
	require.NoError(t, startOnce(t, c))
	plan, err := c.ResolveSeal(nil)
	require.NoError(t, err)
	assert.Equal(t, SealPlan{Strategy: barrier.SealStrategyNone, Completed: true}, plan)
	require.NoError(t, startOnce(t, c), "a second start opens the same store")
}

// startOnce starts a server on c, stops it, and returns the start error.
func startOnce(t *testing.T, c *Config) error {
	t.Helper()
	srv, err := NewEmbeddedServer(c, newTestLogger(t))
	require.NoError(t, err)
	startErr := srv.Start(context.Background())
	require.NoError(t, srv.Stop(context.Background()))
	return startErr
}
