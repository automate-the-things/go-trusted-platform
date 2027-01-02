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
	"testing"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/barrier"
)

// TestToQuicBaaSConfig_BarrierShamir proves a shamir barrier selects the
// embedded server's Shamir seal strategy with the configured M-of-N — the
// only barrier that enforces the quorum a shamir /init asks for.
func TestToQuicBaaSConfig_BarrierShamir(t *testing.T) {
	c := &Config{
		DataDir:                t.TempDir(),
		SPIFFETrustDomain:      "example.internal",
		BarrierSealStrategy:    "shamir",
		BarrierShamirThreshold: 3,
		BarrierShamirShares:    5,
	}
	c.SetDefaults()
	cfg := c.ToQuicBaaSConfig()
	assert.Equal(t, "shamir", cfg.Seal.Strategy)
	assert.Equal(t, 3, cfg.Seal.Threshold)
	assert.Equal(t, 5, cfg.Seal.TotalShares)
}

// TestToQuicBaaSConfig_BarrierShamirDefaultQuorum proves an unset M-of-N
// keeps the embedded server's own Shamir defaults rather than zeroing them.
func TestToQuicBaaSConfig_BarrierShamirDefaultQuorum(t *testing.T) {
	c := &Config{DataDir: t.TempDir(), SPIFFETrustDomain: "example.internal", BarrierSealStrategy: "shamir"}
	c.SetDefaults()
	cfg := c.ToQuicBaaSConfig()
	defaults := quicbaas.EmbeddedServerConfig().Seal
	assert.Equal(t, "shamir", cfg.Seal.Strategy)
	assert.Equal(t, defaults.Threshold, cfg.Seal.Threshold)
	assert.Equal(t, defaults.TotalShares, cfg.Seal.TotalShares)
}

// A node is sealed when the configuration says nothing about the barrier: the
// seal is enabled and the strategy is the platform's default, auto.
func TestToQuicBaaSConfig_SealIsOnByDefault(t *testing.T) {
	c := &Config{DataDir: t.TempDir(), SPIFFETrustDomain: "example.internal"}
	c.SetDefaults()
	cfg := c.ToQuicBaaSConfig()
	assert.True(t, cfg.Seal.Enabled)
	assert.Equal(t, barrier.SealStrategyAuto, cfg.Seal.Strategy)
	assert.False(t, cfg.Seal.StrategyExplicit, "auto names no strategy")
	assert.Equal(t, c.DataDir+"/tpm2-keys", cfg.Seal.TPM2.KeyDir, "sealed blobs stay in the data directory")
}

// A named strategy reaches the node as it is named, with the register and the
// bank of the platform's own TPM configuration, and never as auto.
func TestToQuicBaaSConfig_NamedStrategyIsHandedOver(t *testing.T) {
	cases := map[string]string{
		"passphrase": "passphrase",
		"software":   "passphrase",
		"tpm2":       "tpm2",
		"pkcs11":     "pkcs11",
		"none":       "none",
	}
	for named, want := range cases {
		t.Run(named, func(t *testing.T) {
			c := &Config{
				DataDir:             t.TempDir(),
				SPIFFETrustDomain:   "example.internal",
				BarrierSealStrategy: named,
				TPMPlatformPCR:      23,
				TPMPlatformPCRBank:  "sha384",
			}
			c.SetDefaults()
			cfg := c.ToQuicBaaSConfig()
			assert.True(t, cfg.Seal.Enabled)
			assert.Equal(t, want, cfg.Seal.Strategy)
			assert.True(t, cfg.Seal.StrategyExplicit)
			assert.EqualValues(t, 23, cfg.Seal.TPM2.PCR)
			assert.Equal(t, "sha384", cfg.Seal.TPM2.PCRBank)
		})
	}
}

// The embedded server's TPM probe and tpm2 seal strategy open the platform's
// TPM: a set TPMDevice reaches seal.tpm2.device.
func TestToQuicBaaSConfig_TPMDevice(t *testing.T) {
	c := &Config{
		DataDir:           t.TempDir(),
		SPIFFETrustDomain: "example.internal",
		TPMDevice:         "/tmp/swtpm/swtpm.sock",
	}
	c.SetDefaults()
	cfg := c.ToQuicBaaSConfig()
	assert.Equal(t, "/tmp/swtpm/swtpm.sock", cfg.Seal.TPM2.Device)
}

// No TPMDevice keeps the upstream default; an empty device is never written.
func TestToQuicBaaSConfig_TPMDeviceUnsetKeepsDefault(t *testing.T) {
	c := &Config{DataDir: t.TempDir(), SPIFFETrustDomain: "example.internal"}
	c.SetDefaults()
	cfg := c.ToQuicBaaSConfig()
	assert.Equal(t, quicbaas.EmbeddedServerConfig().Seal.TPM2.Device, cfg.Seal.TPM2.Device)
}
