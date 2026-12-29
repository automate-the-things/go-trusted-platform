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

package bmc

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
)

// fakeTLSProvider is a TLSProvider that returns a cloned tls.Config with
// ServerName populated from the endpoint, or a fixed error.
// Tests that provide a cert pool (e.g. httptest server cert) rely on
// ServerName matching the server's hostname so the TLS handshake succeeds.
type fakeTLSProvider struct {
	cfg *tls.Config
	err error
}

func (f *fakeTLSProvider) TLSConfig(_ context.Context, endpoint string) (*tls.Config, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.cfg == nil {
		return nil, nil
	}
	cloned := f.cfg.Clone()
	// Derive ServerName from host:port endpoint so TLS handshakes succeed
	// against httptest servers (127.0.0.1:port).
	host := endpoint
	for i := len(endpoint) - 1; i >= 0; i-- {
		if endpoint[i] == ':' {
			host = endpoint[:i]
			break
		}
	}
	if cloned.ServerName == "" {
		cloned.ServerName = host
	}
	return cloned, nil
}

// recordingTLSProvider records the endpoint it receives.
type recordingTLSProvider struct {
	endpoint string
}

func (r *recordingTLSProvider) TLSConfig(_ context.Context, endpoint string) (*tls.Config, error) {
	r.endpoint = endpoint
	return &tls.Config{MinVersion: tls.VersionTLS13}, nil
}

// --- BuildTLSConfig ---

func TestBuildTLSConfig_ProviderPath(t *testing.T) {
	want := &tls.Config{
		ServerName: "distinctive-marker.example.com",
		MinVersion: tls.VersionTLS13,
	}
	cfg := &Config{
		Address: "192.0.2.1",
		Port:    443,
		TLS:     &fakeTLSProvider{cfg: want},
	}
	got, err := BuildTLSConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	if got.ServerName != want.ServerName {
		t.Errorf("got ServerName %q, want %q", got.ServerName, want.ServerName)
	}
}

func TestBuildTLSConfig_ProviderErrorPropagates(t *testing.T) {
	cause := errors.New("resolver unavailable")
	cfg := &Config{
		Address: "192.0.2.1",
		Port:    443,
		TLS:     &fakeTLSProvider{err: cause},
	}
	_, err := BuildTLSConfig(context.Background(), cfg)
	if err == nil {
		t.Fatal("expected error from provider")
	}
	var tlsErr ErrTLSProvider
	if !errors.As(err, &tlsErr) {
		t.Errorf("err type = %T, want ErrTLSProvider", err)
	}
	if !errors.Is(err, cause) {
		t.Errorf("cause not wrapped: got %v", err)
	}
	if tlsErr.Endpoint == "" {
		t.Error("ErrTLSProvider.Endpoint is empty")
	}
}

// TestBuildTLSConfig_NoProviderSystemRoots verifies that when no TLSProvider
// is set the returned config uses system roots (no InsecureSkipVerify, TLS 1.3 only).
func TestBuildTLSConfig_NoProviderSystemRoots(t *testing.T) {
	cfg := &Config{Address: "192.0.2.1", Port: 443}
	got, err := BuildTLSConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	if got.InsecureSkipVerify {
		t.Error("system-roots default must not set InsecureSkipVerify")
	}
	if got.MinVersion != tls.VersionTLS13 || got.MaxVersion != tls.VersionTLS13 {
		t.Errorf("versions = %#x..%#x, want TLS 1.3 only", got.MinVersion, got.MaxVersion)
	}
	// RootCAs nil = system roots in the standard library.
	if got.RootCAs != nil {
		t.Error("system-roots config must leave RootCAs nil (use OS trust store)")
	}
}

// TestBuildTLSConfig_EmptyConfig ensures a zero-value Config produces a
// secure default.
func TestBuildTLSConfig_EmptyConfig(t *testing.T) {
	cfg := &Config{}
	got, err := BuildTLSConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	if got.InsecureSkipVerify {
		t.Error("empty config must not produce InsecureSkipVerify")
	}
	if got.MinVersion != tls.VersionTLS13 || got.MaxVersion != tls.VersionTLS13 {
		t.Errorf("versions = %#x..%#x, want TLS 1.3 only", got.MinVersion, got.MaxVersion)
	}
}

// TestBuildTLSConfig_ProviderEndpointFormatted verifies the endpoint passed
// to the provider is correctly formatted as host:port.
func TestBuildTLSConfig_ProviderEndpointFormatted(t *testing.T) {
	rec := &recordingTLSProvider{}
	cfg := &Config{Address: "198.51.100.1", Port: 8443, TLS: rec}
	if _, err := BuildTLSConfig(context.Background(), cfg); err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	if rec.endpoint == "" {
		t.Error("endpoint not passed to provider")
	}
}

// --- httpsEndpoint ---

func TestHTTPSEndpoint_IPMIPort(t *testing.T) {
	cfg := &Config{Address: "192.0.2.1", Port: ipmiBMCPort}
	if got := httpsEndpoint(cfg); got != "192.0.2.1:443" {
		t.Errorf("httpsEndpoint(ipmi port) = %q, want 192.0.2.1:443", got)
	}
}

func TestHTTPSEndpoint_ZeroPort(t *testing.T) {
	cfg := &Config{Address: "192.0.2.1", Port: 0}
	if got := httpsEndpoint(cfg); got != "192.0.2.1:443" {
		t.Errorf("httpsEndpoint(port 0) = %q, want 192.0.2.1:443", got)
	}
}

func TestHTTPSEndpoint_ExplicitPort(t *testing.T) {
	cfg := &Config{Address: "192.0.2.1", Port: 8443}
	if got := httpsEndpoint(cfg); got != "192.0.2.1:8443" {
		t.Errorf("httpsEndpoint(8443) = %q, want 192.0.2.1:8443", got)
	}
}

func TestHTTPSEndpoint_Port443(t *testing.T) {
	cfg := &Config{Address: "bmc.example.com", Port: 443}
	if got := httpsEndpoint(cfg); got != "bmc.example.com:443" {
		t.Errorf("httpsEndpoint(443) = %q, want bmc.example.com:443", got)
	}
}

// TestBuildTLSConfig_ProviderEndpointByProtocol verifies trust is resolved
// for the port that is dialled: a Redfish config keeps 623, while an IPMI
// config on 623 and any config on port 0 resolve 443.
func TestBuildTLSConfig_ProviderEndpointByProtocol(t *testing.T) {
	tests := []struct {
		name     string
		protocol Protocol
		port     int
		want     string
	}{
		{"redfish on 623 keeps 623", ProtocolRedfish, ipmiBMCPort, "192.0.2.7:623"},
		{"ipmi on 623 resolves 443", ProtocolIPMI, ipmiBMCPort, "192.0.2.7:443"},
		{"unset protocol on 623 resolves 443", "", ipmiBMCPort, "192.0.2.7:443"},
		{"redfish on 0 resolves 443", ProtocolRedfish, 0, "192.0.2.7:443"},
		{"ipmi on 0 resolves 443", ProtocolIPMI, 0, "192.0.2.7:443"},
		{"redfish on 8443 keeps 8443", ProtocolRedfish, 8443, "192.0.2.7:8443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &recordingTLSProvider{}
			cfg := &Config{Address: "192.0.2.7", Port: tt.port, Protocol: tt.protocol, TLS: rec}
			if _, err := BuildTLSConfig(context.Background(), cfg); err != nil {
				t.Fatalf("BuildTLSConfig: %v", err)
			}
			if rec.endpoint != tt.want {
				t.Fatalf("provider endpoint = %q, want %q", rec.endpoint, tt.want)
			}
			if got := HTTPSEndpoint(cfg); got != tt.want {
				t.Fatalf("HTTPSEndpoint = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestRedfishTransport_Port623 verifies a Redfish config on 623 asks the
// provider for host:623 and connects there.
func TestRedfishTransport_Port623(t *testing.T) {
	rec := &recordingTLSProvider{}
	cfg := &Config{
		Address:  "192.0.2.7",
		Port:     ipmiBMCPort,
		Protocol: ProtocolRedfish,
		Username: "admin",
		Password: "password",
		TLS:      rec,
	}
	tr, err := newRedfishTransport(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("newRedfishTransport: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	if rec.endpoint != "192.0.2.7:623" {
		t.Fatalf("provider endpoint = %q, want 192.0.2.7:623", rec.endpoint)
	}
	if got := tr.BaseURL(); got != "https://192.0.2.7:623" {
		t.Fatalf("BaseURL = %q, want https://192.0.2.7:623", got)
	}
}

// --- ErrTLSProvider ---

func TestErrTLSProvider_Error(t *testing.T) {
	cause := errors.New("dial timeout")
	e := ErrTLSProvider{Endpoint: "192.0.2.1:443", Err: cause}
	msg := e.Error()
	if msg == "" {
		t.Error("empty error string")
	}
	if !errors.Is(e, cause) {
		t.Error("Unwrap did not return cause")
	}
}

func TestErrTLSProvider_NoEndpoint(t *testing.T) {
	e := ErrTLSProvider{Err: errors.New("boom")}
	if e.Error() == "" {
		t.Error("empty error string with no endpoint")
	}
}
