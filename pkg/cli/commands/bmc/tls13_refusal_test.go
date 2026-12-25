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
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// tls12OnlyPeer is a management controller, or a platformd, that speaks
// TLS 1.2 and nothing newer. requests counts the HTTP requests that
// reached it.
type tls12OnlyPeer struct {
	server   *httptest.Server
	requests atomic.Int64
	caPath   string
}

func newTLS12OnlyPeer(t *testing.T) *tls12OnlyPeer {
	t.Helper()
	p := &tls12OnlyPeer{}
	p.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	p.server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	p.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	p.server.StartTLS()
	t.Cleanup(p.server.Close)

	// Trust the peer's certificate, so only the version can refuse it.
	p.caPath = filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(p.caPath,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.server.Certificate().Raw}), 0o600))
	return p
}

func (p *tls12OnlyPeer) addr() string { return p.server.Listener.Addr().String() }

func (p *tls12OnlyPeer) hostPort(t *testing.T) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(p.addr())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port
}

func requireTLS13Refused(t *testing.T, p *tls12OnlyPeer, err error) {
	t.Helper()
	var refused bmc.ErrTLS13Required
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, p.addr(), refused.Address)
	assert.Contains(t, err.Error(), "does not speak TLS 1.3")
}

// tls13Verbs is every verb group of `platformctl bmc` that reaches a peer
// over HTTPS.
var tls13Verbs = [][]string{
	{"power-on"}, {"power-off"}, {"power-reset"}, {"power-cycle"}, {"power-status"},
	{"set-boot-device", "--device", "pxe"}, {"get-boot-device"},
	{"mount-iso", "--iso-url", "https://192.0.2.1/boot.iso"}, {"unmount-iso"}, {"media-status"},
	{"sensors"}, {"system-info"},
}

// TestStandalone_TLS12ControllerRefused: talking to the controller
// directly, every verb fails with bmc.ErrTLS13Required and none connects.
func TestStandalone_TLS12ControllerRefused(t *testing.T) {
	p := newTLS12OnlyPeer(t)
	host, port := p.hostPort(t)
	standalone := []string{
		"--bmc-host", host,
		"--bmc-port", strconv.Itoa(port),
		"--bmc-user", "admin",
		"--bmc-pass", "secret",
		"--bmc-protocol", "redfish",
		"--bmc-ca-file", p.caPath,
	}
	// The cert, user and mac groups reach the controller directly only in
	// standalone mode; through platformd they use platformd's own link.
	verbs := append([][]string{
		{"mac"}, {"cert", "get"}, {"cert", "status"},
		{"user", "list"}, {"user", "delete", "--username", "op"},
	}, tls13Verbs...)
	for _, verb := range verbs {
		t.Run(strings.Join(verb, " "), func(t *testing.T) {
			out, err := runBMC(t, tableGetFlags(), withArgs(verb, standalone...)...)
			requireTLS13Refused(t, p, err)
			assert.Empty(t, out)
		})
	}
	assert.Zero(t, p.requests.Load(), "no request may reach a TLS 1.2 controller")
}

// TestDaemonMode_TLS12PeerRefused: through platformd, every verb fails
// with bmc.ErrTLS13Required when platformd's address speaks only TLS 1.2.
func TestDaemonMode_TLS12PeerRefused(t *testing.T) {
	clearPlatformTLSEnv(t)
	p := newTLS12OnlyPeer(t)
	daemon := []string{
		"--server-url", p.server.URL,
		"--profile-id", "server-01",
		"--ca-cert", p.caPath,
	}
	verbs := append([][]string{{"provision"}}, tls13Verbs...)
	for _, verb := range verbs {
		t.Run(strings.Join(verb, " "), func(t *testing.T) {
			_, err := runBMC(t, tableGetFlags(), withArgs(verb, daemon...)...)
			requireTLS13Refused(t, p, err)
		})
	}
	assert.Zero(t, p.requests.Load(), "no request may reach a TLS 1.2 peer")
}

// TestCaptureAndConfirmSPKI_TLS12ControllerRefused: the capture dial keeps
// its skipped verification but offers TLS 1.3 only, so a TLS 1.2
// controller is refused before any certificate is captured or pinned.
func TestCaptureAndConfirmSPKI_TLS12ControllerRefused(t *testing.T) {
	p := newTLS12OnlyPeer(t)
	host, port := p.hostPort(t)
	pin, err := captureAndConfirmSPKI(context.Background(), host, port)
	assert.Empty(t, pin)
	var dialErr ErrBMCCaptureDial
	require.ErrorAs(t, err, &dialErr)
	requireTLS13Refused(t, p, err)
	assert.Zero(t, p.requests.Load())
}
