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

package smc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// TestCertManager_TLS12ControllerRefused: the Supermicro CGI certificate
// verbs, read and replace, refuse a controller that speaks only TLS 1.2
// with bmc.ErrTLS13Required, and no request reaches it.
func TestCertManager_TLS12ControllerRefused(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)

	addr := server.Listener.Addr().String()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %s: %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("port %q: %v", portStr, err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	cfg := &bmc.Config{
		Address:  host,
		Port:     port,
		Username: "ADMIN",
		Password: "ADMIN",
		Protocol: bmc.ProtocolRedfish,
		TLS:      &fakeBMCTLSProvider{cfg: &tls.Config{RootCAs: pool, ServerName: host}},
	}
	m, err := NewCertManager(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewCertManager: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	verbs := map[string]func() error{
		"cert-get": func() error { _, err := m.GetWebCertificate(ctx); return err },
		"cert-replace": func() error {
			return m.ReplaceWebCertificate(ctx, []byte("cert"), bmc.NewSecretFromString("key"))
		},
	}
	for name, verb := range verbs {
		t.Run(name, func(t *testing.T) {
			err := verb()
			var refused bmc.ErrTLS13Required
			if !errors.As(err, &refused) {
				t.Fatalf("error %v (%T) is not bmc.ErrTLS13Required", err, err)
			}
			if refused.Address != addr {
				t.Errorf("Address = %q, want %q", refused.Address, addr)
			}
		})
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests reached the TLS 1.2 controller, want none", n)
	}
}
