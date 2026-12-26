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
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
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

// connectProxy is an HTTP CONNECT proxy; it counts the tunnels it opens.
func connectProxy(t *testing.T) (*url.URL, *atomic.Int32) {
	t.Helper()
	tunnels := &atomic.Int32{}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		upstream, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		w.WriteHeader(http.StatusOK)
		client, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		tunnels.Add(1)
		go func() {
			_, _ = io.Copy(upstream, buf)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(client, upstream)
	}))
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	require.NoError(t, err)
	return proxyURL, tunnels
}

// TestRequests_TLS12PeerBehindProxyRefused: behind a CONNECT proxy the
// transport makes the peer's handshake itself, and the refusal is still
// bmc.ErrTLS13Required naming the peer, not the proxy.
func TestRequests_TLS12PeerBehindProxyRefused(t *testing.T) {
	clearPlatformTLSEnv(t)
	p := newTLS12OnlyPeer(t)
	proxyURL, tunnels := connectProxy(t)
	client, err := newBMCHTTPClient(&bmcFlags{caCert: p.caPath})
	require.NoError(t, err)
	client.Transport.(*http.Transport).Proxy = http.ProxyURL(proxyURL)

	ctx := context.Background()
	for name, do := range map[string]func() error{
		"get":    func() error { return doGet(ctx, client, p.server.URL, nil) },
		"post":   func() error { return doPost(ctx, client, p.server.URL, nil, nil) },
		"delete": func() error { return doDelete(ctx, client, p.server.URL, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			before := tunnels.Load()
			err := do()
			requireTLS13Refused(t, p, err)
			var failed ErrRequestFailed
			require.ErrorAs(t, err, &failed)
			assert.Greater(t, tunnels.Load(), before, "the request did not use the proxy")
		})
	}
	assert.Zero(t, p.requests.Load(), "no request may reach a TLS 1.2 peer")
}

func TestHostPort(t *testing.T) {
	for in, want := range map[string]string{
		"https://platform.example/x":  "platform.example:443",
		"http://platform.example":     "platform.example:80",
		"https://platform.example:81": "platform.example:81",
		"https://[2001:db8::1]/x":     "[2001:db8::1]:443",
	} {
		u, err := url.Parse(in)
		require.NoError(t, err)
		assert.Equal(t, want, hostPort(u))
	}
}

// remoteGRPCFlags points the CLI at addr over gRPC, trusting caPath.
func remoteGRPCFlags(addr, caPath string) func() *cli.CommonFlags {
	return func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormat("table"),
			NoColor:      true,
			GetContext: func() (*cli.Context, error) {
				return &cli.Context{Name: "remote", Type: cli.ContextTypeRemote, Protocol: "grpc",
					Remote: &cli.RemoteContext{Server: addr, CACert: caPath}}, nil
			},
		}
	}
}

// TestDaemonMode_TLS12PlatformdRefusedOverGRPC: the verbs that reach
// platformd over gRPC report a TLS 1.2-only platformd as the typed refusal too.
func TestDaemonMode_TLS12PlatformdRefusedOverGRPC(t *testing.T) {
	previous := readPassword
	readPassword = func(int) ([]byte, error) { return []byte("Secret-12345"), nil }
	t.Cleanup(func() { readPassword = previous })

	p := newTLS12OnlyPeer(t)
	certFile, keyFile := filepath.Join(t.TempDir(), "c.pem"), filepath.Join(t.TempDir(), "k.pem")
	require.NoError(t, os.WriteFile(certFile, []byte("cert"), 0o600))
	require.NoError(t, os.WriteFile(keyFile, []byte("key"), 0o600))
	for _, verb := range [][]string{
		{"cert", "get"}, {"cert", "status"},
		{"cert", "replace", "--cert", certFile, "--key", keyFile},
		{"cert", "restore", "--factory"},
		{"enroll", "--backups-dir", t.TempDir()},
		{"user", "list"},
		{"user", "create", "--username", "op", "--role", "operator"},
		{"user", "delete", "--username", "op"},
		{"user", "update-password", "--username", "op"},
		{"user", "update-access", "--username", "op", "--role", "operator"},
	} {
		t.Run(strings.Join(verb[:min(2, len(verb))], " "), func(t *testing.T) {
			_, err := runBMC(t, remoteGRPCFlags(p.addr(), p.caPath), withArgs(verb, "--profile-id", "7")...)
			requireTLS13Refused(t, p, err)
		})
	}
	assert.Zero(t, p.requests.Load(), "no request may reach a TLS 1.2 platformd")
}

// TestGRPCTLS13Refusal_OtherErrorsUnchanged: only a failed handshake with
// platformd is platformd's refusal. A status platformd sent about a
// controller's TLS version is passed on as it is.
func TestGRPCTLS13Refusal_OtherErrorsUnchanged(t *testing.T) {
	const version = "remote error: tls: protocol version not supported"
	for name, err := range map[string]error{
		"nil":                 nil,
		"not a status":        errors.New(version),
		"controller refusal":  status.Error(codes.Internal, version),
		"unavailable backend": status.Error(codes.Unavailable, version),
		"untrusted peer":      status.Error(codes.Unavailable, "authentication handshake failed: tls: failed to verify certificate"),
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, err, grpcTLS13Refusal(remoteGRPCFlags("192.0.2.1:10443", ""), err))
		})
	}
}

// TestPlatformdGRPCAddr: the refusal names the context's gRPC address.
func TestPlatformdGRPCAddr(t *testing.T) {
	flagsFor := func(ctx *cli.Context, err error) func() *cli.CommonFlags {
		return func() *cli.CommonFlags {
			return &cli.CommonFlags{GetContext: func() (*cli.Context, error) { return ctx, err }}
		}
	}
	for name, tc := range map[string]struct {
		flags func() *cli.CommonFlags
		want  string
	}{
		"remote":          {remoteGRPCFlags("192.0.2.1:10443", ""), "192.0.2.1:10443"},
		"local":           {flagsFor(&cli.Context{Local: &cli.LocalContext{GRPCAddr: "localhost:10443"}}, nil), "localhost:10443"},
		"no address":      {flagsFor(&cli.Context{}, nil), "platformd"},
		"context error":   {flagsFor(nil, errors.New("unreadable")), "platformd"},
		"no context":      {tableGetFlags(), "platformd"},
	} {
		t.Run(name, func(t *testing.T) { assert.Equal(t, tc.want, platformdGRPCAddr(tc.flags)) })
	}
}
