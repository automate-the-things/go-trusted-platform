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
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// remoteTLSTestConfig is RemoteConfig with the CA path a network transport
// needs to pass Validate. The file is never opened by Validate.
func remoteTLSTestConfig(transport Transport, address string) *Config {
	cfg := RemoteConfig(transport, address)
	cfg.TLSCACert = "/etc/quicbaas/ca.crt"
	return cfg
}

// TestConfig_Validate_RemoteTLS covers the client TLS keys of the network
// transports: the SDK refuses a network connection without TLS, so Validate
// refuses a grpc, rest or quic transport with no tls-ca-cert, and a client
// certificate without its key (or the reverse).
func TestConfig_Validate_RemoteTLS(t *testing.T) {
	tests := []struct {
		name       string
		transport  Transport
		address    string
		caCert     string
		clientCert string
		clientKey  string
		wantField  string
	}{
		{"grpc no CA", TransportGRPC, "localhost:10443", "", "", "", "TLSCACert"},
		{"rest no CA", TransportREST, "https://localhost:8443", "", "", "", "TLSCACert"},
		{"quic no CA", TransportQUIC, "localhost:9444", "", "", "", "TLSCACert"},
		{"grpc CA only", TransportGRPC, "localhost:10443", "/ca.crt", "", "", ""},
		{"grpc mTLS pair", TransportGRPC, "localhost:10443", "/ca.crt", "/c.crt", "/c.key", ""},
		{"grpc cert without key", TransportGRPC, "localhost:10443", "/ca.crt", "/c.crt", "", "TLSClientKey"},
		{"quic key without cert", TransportQUIC, "localhost:9444", "/ca.crt", "", "/c.key", "TLSClientKey"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{
				Transport:      tt.transport,
				Address:        tt.address,
				TLSCACert:      tt.caCert,
				TLSClientCert:  tt.clientCert,
				TLSClientKey:   tt.clientKey,
				RequestTimeout: 30 * time.Second,
			}
			err := cfg.Validate()
			if tt.wantField == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			var invalid ErrInvalidConfig
			require.ErrorAs(t, err, &invalid)
			assert.Equal(t, tt.wantField, invalid.Field)
			assert.Contains(t, invalid.Reason, "transport "+tt.transport.String())
		})
	}
}

// TestConfig_Validate_RemoteTLS_NotRequiredOffNetwork pins that the unix
// transport (local IPC, no TLS in the SDK) and the embedded transport do not
// need the client TLS keys.
func TestConfig_Validate_RemoteTLS_NotRequiredOffNetwork(t *testing.T) {
	unix := &Config{Transport: TransportUnix, UnixSocket: "/run/quicbaas.sock", RequestTimeout: 30 * time.Second}
	require.NoError(t, unix.Validate())

	embedded := TestConfig(t)
	require.NoError(t, embedded.Validate())
}

// TestConfig_SDKTLSConfig maps the four keys onto the SDK's TLSConfig.
func TestConfig_SDKTLSConfig(t *testing.T) {
	cfg := &Config{
		TLSCACert:     "/q/certs/ca-chain.crt",
		TLSClientCert: "/q/admin/admin.crt",
		TLSClientKey:  "/q/admin/admin.key",
		TLSServerName: "localhost",
	}
	assert.Equal(t, quicbaassdk.TLSConfig{
		CertFile:   "/q/admin/admin.crt",
		KeyFile:    "/q/admin/admin.key",
		CAFile:     "/q/certs/ca-chain.crt",
		ServerName: "localhost",
	}, cfg.SDKTLSConfig())
	assert.NotNil(t, cfg.SDKTLSOption())
}
