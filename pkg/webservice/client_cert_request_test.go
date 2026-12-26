// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package webservice

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
)

// TestRequestOptionalClientCert_AsksForCertificate is the behavior every
// mTLS-gated surface on this listener depends on. With ClientAuth left at
// NoClientCert the server sends no CertificateRequest, so no handler ever
// sees a peer certificate — the device routes could only answer 401 and
// the gateway control plane had no identity to bind telemetry to.
func TestRequestOptionalClientCert_AsksForCertificate(t *testing.T) {
	cfg := &tls.Config{ClientCAs: x509.NewCertPool()}

	got := requestOptionalClientCert(cfg)

	if got.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatalf("ClientAuth = %v, want tls.VerifyClientCertIfGiven", got.ClientAuth)
	}
	if !got.SessionTicketsDisabled {
		t.Fatal("a listener that checks client certificates issues session tickets")
	}
}

// TestRequestOptionalClientCert_DoesNotRequire pins the "if given" half.
// Requiring a certificate would lock every browser out of the WebUI and
// every JWT-authenticated client out of the API, since they share this
// listener and present no certificate.
func TestRequestOptionalClientCert_DoesNotRequire(t *testing.T) {
	cfg := requestOptionalClientCert(&tls.Config{ClientCAs: x509.NewCertPool()})

	if cfg.ClientAuth == tls.RequireAndVerifyClientCert || cfg.ClientAuth == tls.RequireAnyClientCert {
		t.Fatalf("ClientAuth = %v; a shared listener must not require a client certificate", cfg.ClientAuth)
	}
}

// TestRequestOptionalClientCert_PreservesStricterSetting ensures the
// normalization never weakens a configuration that already requires and
// verifies a client certificate.
func TestRequestOptionalClientCert_PreservesStricterSetting(t *testing.T) {
	cfg := &tls.Config{
		ClientCAs:  x509.NewCertPool(),
		ClientAuth: tls.RequireAndVerifyClientCert,
	}

	if got := requestOptionalClientCert(cfg); got.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("ClientAuth = %v, want the stricter RequireAndVerifyClientCert preserved", got.ClientAuth)
	}
}

// TestRequestOptionalClientCert_WithoutClientCAs covers the case with no
// pool to verify against: asking for a certificate that can never be
// verified would only produce unverifiable peer certificates, so the
// config is left alone and the cert-bound handlers fail closed instead.
func TestRequestOptionalClientCert_WithoutClientCAs(t *testing.T) {
	cfg := requestOptionalClientCert(&tls.Config{})

	if cfg.ClientAuth != tls.NoClientCert {
		t.Fatalf("ClientAuth = %v, want tls.NoClientCert with no ClientCAs", cfg.ClientAuth)
	}
	if cfg.SessionTicketsDisabled {
		t.Fatal("a listener that checks no client certificate lost its session tickets")
	}
}

// TestRequestOptionalClientCert_NoTicketsWithoutClientCAs: a configuration
// that already asks for a certificate, verified against the system roots, gets
// the ticket policy although it carries no pool, and keeps its ClientAuth.
func TestRequestOptionalClientCert_NoTicketsWithoutClientCAs(t *testing.T) {
	for _, auth := range []tls.ClientAuthType{
		tls.RequestClientCert,
		tls.RequireAnyClientCert,
		tls.VerifyClientCertIfGiven,
		tls.RequireAndVerifyClientCert,
	} {
		t.Run(auth.String(), func(t *testing.T) {
			cfg := requestOptionalClientCert(&tls.Config{ClientAuth: auth})
			if cfg.ClientAuth != auth {
				t.Errorf("ClientAuth = %v, want %v kept", cfg.ClientAuth, auth)
			}
			if !cfg.SessionTicketsDisabled {
				t.Error("a listener that checks client certificates issues session tickets")
			}
		})
	}
}

// TestRequestOptionalClientCert_NilConfig covers the nil input rather
// than panicking inside the TLS build path.
func TestRequestOptionalClientCert_NilConfig(t *testing.T) {
	if got := requestOptionalClientCert(nil); got != nil {
		t.Fatalf("got = %v, want nil", got)
	}
}

// TestRequestOptionalClientCert_CoversAPerClientConfiguration: a configuration
// selected per client replaces the listener's for the handshake, so one that
// checks client certificates issues no session ticket either, and the
// selector's own configuration is not modified.
func TestRequestOptionalClientCert_CoversAPerClientConfiguration(t *testing.T) {
	for _, tc := range []struct {
		auth        tls.ClientAuthType
		wantTickets bool
	}{
		{tls.NoClientCert, true},
		{tls.VerifyClientCertIfGiven, false},
		{tls.RequireAndVerifyClientCert, false},
	} {
		t.Run(tc.auth.String(), func(t *testing.T) {
			own := &tls.Config{ClientAuth: tc.auth}
			cfg := requestOptionalClientCert(&tls.Config{
				GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return own, nil },
			})
			got, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
			if err != nil {
				t.Fatal(err)
			}
			if got.SessionTicketsDisabled == tc.wantTickets {
				t.Errorf("SessionTicketsDisabled = %v with ClientAuth %v", got.SessionTicketsDisabled, tc.auth)
			}
			if own.SessionTicketsDisabled {
				t.Error("the selector's own configuration was modified")
			}
		})
	}
}

// TestRequestOptionalClientCert_PerClientRefusalAndFallback: the selector's
// error is returned, and a nil configuration still means the listener's own.
func TestRequestOptionalClientCert_PerClientRefusalAndFallback(t *testing.T) {
	refusal := errors.New("no configuration for this client")
	for name, want := range map[string]error{"refusal": refusal, "fallback": nil} {
		t.Run(name, func(t *testing.T) {
			cfg := requestOptionalClientCert(&tls.Config{
				GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, want },
			})
			got, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
			if got != nil || !errors.Is(err, want) {
				t.Fatalf("got (%v, %v), want (nil, %v)", got, err, want)
			}
		})
	}
}
