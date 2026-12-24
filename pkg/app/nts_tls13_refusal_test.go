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
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// TestNTSServedCertificate_TLS12ServerRefused: the sweep's capture dial
// keeps its skipped verification but offers TLS 1.3 only, so a key
// exchange endpoint that speaks only TLS 1.2 is refused with
// bmc.ErrTLS13Required naming its address, and no certificate is read.
func TestNTSServedCertificate_TLS12ServerRefused(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	addr := server.Listener.Addr().String()

	served, err := ntsServedCertificate(context.Background(), addr)
	assert.Nil(t, served)
	var typed *ErrNTSProvision
	require.ErrorAs(t, err, &typed)
	var refused bmc.ErrTLS13Required
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, addr, refused.Address)
}
