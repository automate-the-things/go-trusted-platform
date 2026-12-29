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

package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// TestNTSServedCertificate_TLS12ServerRefused: the sweep's capture dial
// keeps its skipped verification but offers TLS 1.3 only, so a key
// exchange endpoint that speaks only TLS 1.2 is refused with
// bmc.ErrTLS13Required naming its address, and no certificate is read.
func TestNTSServedCertificate_TLS12ServerRefused(t *testing.T) {
	addr := tls12OnlyServer(t)

	served, err := ntsServedCertificate(context.Background(), addr)
	assert.Nil(t, served)
	var typed *ErrNTSProvision
	require.ErrorAs(t, err, &typed)
	var refused bmc.ErrTLS13Required
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, addr, refused.Address)
}

// tls12OnlyServer serves TLS 1.2 only and returns its address.
func tls12OnlyServer(t *testing.T) string {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

// TestNTSSweep_TLS12ServerIsNotReissued: a new certificate cannot give the
// endpoint TLS 1.3, so the sweep records the refusal as the target's failure
// and issues nothing, however often it runs.
func TestNTSSweep_TLS12ServerIsNotReissued(t *testing.T) {
	addr := tls12OnlyServer(t)
	app := ntsTestApp()
	app.RegisterNTSCertTarget(context.Background())
	target, ok := app.certTargets().Get("nts-server")
	require.True(t, ok)

	reissued := 0
	target.Current = func(ctx context.Context) (*x509.Certificate, error) {
		return ntsServedCertificate(ctx, addr)
	}
	target.Reissue = func(context.Context) error {
		reissued++
		return nil
	}
	reg := NewCertTargetRegistry()
	require.NoError(t, reg.Register(target))

	for range 2 {
		results, _ := runCertRenewalSweep(context.Background(), reg, DefaultCertRenewalThreshold, time.Now(), nil)
		require.Len(t, results, 1)
		assert.Equal(t, "failed", results[0].Action)
		assert.Contains(t, results[0].Error, "does not speak TLS 1.3")
		assert.Contains(t, results[0].Error, addr)
	}
	assert.Zero(t, reissued, "a TLS version refusal must not reissue the certificate")
}
