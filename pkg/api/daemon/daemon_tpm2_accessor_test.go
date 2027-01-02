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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"fmt"
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// =============================================================================
// Daemon TPM2Service Tests
// =============================================================================

func TestDaemon_TPM2Service(t *testing.T) {
	t.Run("TPM2Service returns nil when not set", func(t *testing.T) {
		socketPath := fmt.Sprintf("/tmp/test-tpm2svc-%d.sock", os.Getpid())
		defer os.Remove(socketPath)

		config := testConfig(socketPath)
		config.EnableREST = false
		config.EnableMCP = false
		config.EnableQUIC = false

		d, err := New(config)
		if err != nil {
			t.Fatalf("New() failed: %v", err)
		}

		// TPM2Service should return nil when not configured
		svc := d.TPM2Service()
		assert.Nil(t, svc)
	})
}

// =============================================================================
// Daemon SetTPM2Service Tests
// =============================================================================

func TestDaemon_SetTPM2Service_NilService(t *testing.T) {
	d := &Daemon{
		logger: logging.NewLogger(slog.LevelDebug, nil),
	}

	// Setting nil should return early
	d.SetTPM2Service(nil)

	assert.Nil(t, d.tpm2Service)
}

func TestDaemon_SetTPM2Service_WithService(t *testing.T) {
	mockTPM := &mockTPM2MCPService{}
	mockProvider := &MCPServiceProvider{
		logger: logging.NewLogger(slog.LevelDebug, nil).Slog(),
	}

	d := &Daemon{
		logger:      logging.NewLogger(slog.LevelDebug, nil),
		mcpProvider: mockProvider,
	}

	d.SetTPM2Service(mockTPM)

	assert.Equal(t, mockTPM, d.tpm2Service)
	assert.Equal(t, mockTPM, mockProvider.tpm2Service)
}

func TestDaemon_TPM2Service_Getter(t *testing.T) {
	mockTPM := &mockTPM2MCPService{}
	d := &Daemon{
		tpm2Service: mockTPM,
	}

	result := d.TPM2Service()
	assert.Equal(t, mockTPM, result)
}

// =============================================================================
// Test Daemon.SetTPM2Service() additional paths
// =============================================================================

func TestFinalCov_Daemon_SetTPM2Service_WithNilProtocolHandlers(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-setidevid-nil-handlers.sock")
	config.EnableREST = false
	config.EnableMCP = false
	config.EnableQUIC = false

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Ensure handlers are nil
	d.concreteRestServer = nil
	d.quicHandler = nil
	d.mcpProvider = nil

	// SetTPM2Service with nil should return early
	d.SetTPM2Service(nil)

	// tpm2Service should remain nil
	if d.tpm2Service != nil {
		t.Error("tpm2Service should be nil after SetTPM2Service(nil)")
	}
}

func TestFinalCov_Daemon_TPM2ServiceAccessor(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-tpm2-accessor.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// TPM2Service should be nil initially
	if d.TPM2Service() != nil {
		t.Error("TPM2Service() should return nil initially")
	}
}
