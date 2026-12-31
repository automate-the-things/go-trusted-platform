package commands

import (
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/proxysvc"
)

// TestBuildAuditSink checks a disabled audit section installs no sink and an
// enabled one builds the SDK sink without dialing quicbaasd up front.
func TestBuildAuditSink(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	assert.Nil(t, buildAuditSink(proxysvc.AuditConfig{}, logger))

	sink := buildAuditSink(proxysvc.AuditConfig{Enabled: true, QuicBaaSAddr: "127.0.0.1:1", Service: "gatewayd"}, logger)
	require.NotNil(t, sink)
	assert.IsType(t, &proxysvc.SDKAuditSink{}, sink)
}

// TestOverlayPlatformdConfig_Defaults checks the overlay dials platformd
// over its local socket unless the proxy section says otherwise.
func TestOverlayPlatformdConfig_Defaults(t *testing.T) {
	tests := []struct {
		name         string
		cfg          *ServeConfig
		wantProtocol string
		wantSocket   string
	}{
		{"no configuration", nil, proxysvc.PlatformdProtocolUnix, proxysvc.DefaultPlatformdSocket},
		{"no proxy section", &ServeConfig{}, proxysvc.PlatformdProtocolUnix, proxysvc.DefaultPlatformdSocket},
		{"a socket without a protocol", &ServeConfig{Proxy: &proxysvc.Config{Platformd: proxysvc.PlatformdConfig{Socket: "/run/p.sock"}}},
			proxysvc.PlatformdProtocolUnix, "/run/p.sock"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pcfg := overlayPlatformdConfig(tc.cfg)
			assert.Equal(t, tc.wantProtocol, pcfg.Protocol)
			assert.Equal(t, tc.wantSocket, pcfg.Socket)
		})
	}
}
