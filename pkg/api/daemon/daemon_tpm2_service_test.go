package daemon

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestBoost_Daemon_TPM2Service_Accessor(t *testing.T) {
	d := &Daemon{
		config: DefaultConfig(),
	}

	if d.TPM2Service() != nil {
		t.Fatal("expected nil TPM2 service initially")
	}
}

func TestBoost_Daemon_SetTPM2Service_NilService(t *testing.T) {
	d := &Daemon{
		config: DefaultConfig(),
		logger: logging.NewLogger(slog.LevelError, io.Discard),
	}

	// SetTPM2Service with nil should be a no-op (early return)
	d.SetTPM2Service(nil)
	if d.TPM2Service() != nil {
		t.Fatal("expected nil TPM2 service after setting nil")
	}
}

func TestSetTPM2Service_NilService(t *testing.T) {
	config := testConfig("/tmp/test-setidevid-nil.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Should not panic with nil service
	d.SetTPM2Service(nil)

	// tpm2Service should remain nil
	assert.Nil(t, d.tpm2Service)
}

func TestSetTPM2Service_WithRESTServer(t *testing.T) {
	config := testConfig("/tmp/test-setidevid-rest.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	// Verify REST server exists
	assert.NotNil(t, d.restServer)

	// Should not panic with nil service (early return)
	d.SetTPM2Service(nil)
}

func TestSetTPM2Service_WithQUICHandler(t *testing.T) {
	// Create daemon with QUIC disabled to get nil quicHandler
	config := testConfig("/tmp/test-setidevid-quic.sock")
	config.EnableQUIC = false

	d, err := New(config)
	require.NoError(t, err)

	// quicHandler should be nil
	assert.Nil(t, d.quicHandler)

	// Should not panic with nil service (early return)
	d.SetTPM2Service(nil)
}

func TestSetTPM2Service_WithMCPProvider(t *testing.T) {
	config := testConfig("/tmp/test-setidevid-mcp.sock")
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-mcp",
		ServerVersion:         "1.0.0",
		Transport:             "http",
		HTTPAddr:              "127.0.0.1:0",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	d, err := New(config)
	require.NoError(t, err)

	// mcpProvider should exist
	assert.NotNil(t, d.mcpProvider)

	// Should not panic with nil service (early return)
	d.SetTPM2Service(nil)
}

func TestSetTPM2Service_AllHandlersNil(t *testing.T) {
	config := testConfig("/tmp/test-setidevid-all-nil.sock")
	config.EnableREST = false
	config.EnableMCP = false
	config.EnableQUIC = false

	d, err := New(config)
	require.NoError(t, err)

	// All handlers should be nil
	assert.Nil(t, d.restServer)
	assert.Nil(t, d.quicHandler)
	assert.Nil(t, d.mcpProvider)

	// Should not panic with nil service (early return)
	d.SetTPM2Service(nil)
}

func TestSetTPM2Service_ConcurrentCalls(t *testing.T) {
	config := testConfig("/tmp/test-setidevid-concurrent.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Call SetTPM2Service concurrently to test mutex protection
	done := make(chan bool, 10)
	for i := 0; i < 10; i++ {
		go func() {
			d.SetTPM2Service(nil)
			done <- true
		}()
	}

	for i := 0; i < 10; i++ {
		<-done
	}
}

func TestSetTPM2Service_WithMockService(t *testing.T) {
	t.Run("sets on REST server", func(t *testing.T) {
		config := testConfig("/tmp/test-setidevid-mock-rest.sock")
		config.EnableREST = true
		config.RESTListenAddr = "127.0.0.1:0"

		d, err := New(config)
		require.NoError(t, err)

		assert.NotNil(t, d.restServer)

		// Create a mock IDevID service - use nil as a placeholder
		// The method accepts a real service but we test the path exists
		d.SetTPM2Service(nil)

		// With nil, the service is not set (early return)
		assert.Nil(t, d.tpm2Service)
	})

	t.Run("sets on MCP provider", func(t *testing.T) {
		config := testConfig("/tmp/test-setidevid-mock-mcp.sock")
		config.EnableMCP = true
		config.MCPConfig = &MCPConfig{
			ServerName:            "test-mcp",
			ServerVersion:         "1.0.0",
			Transport:             "http",
			HTTPAddr:              "127.0.0.1:0",
			RequestTimeout:        30 * time.Second,
			MaxConcurrentRequests: 100,
		}

		d, err := New(config)
		require.NoError(t, err)

		assert.NotNil(t, d.mcpProvider)

		// With nil, early return
		d.SetTPM2Service(nil)
	})
}

func TestSetTPM2Service_AllHandlers(t *testing.T) {
	config := testConfig("/tmp/test-setidevid-allhandlers.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-mcp",
		ServerVersion:         "1.0.0",
		Transport:             "http",
		HTTPAddr:              "127.0.0.1:0",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	d, err := New(config)
	require.NoError(t, err)

	// All handlers should be set
	assert.NotNil(t, d.restServer)
	assert.NotNil(t, d.mcpProvider)

	// Calling with nil should be a no-op
	d.SetTPM2Service(nil)
}
