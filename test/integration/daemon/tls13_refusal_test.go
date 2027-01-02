//go:build integration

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

// tls13_refusal_test.go: every TLS listener of platformd and gatewayd, and
// the SDK's clients, refuse what is not a full TLS 1.3 handshake (#3471).
// The listeners are the real ones, started in this process on loopback, so
// the suite needs no running platformd.

package daemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"

	apidaemon "github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	apiquic "github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/calleradmission"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/proxy"
	gatewaycmd "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/commands"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/proxysvc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/vpn"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/grpc"
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/mcp"
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const (
	tls13ServerName = "localhost"
	tls13Timeout    = 10 * time.Second
	// versionRefused is crypto/tls's text for the protocol_version alert.
	versionRefused = "protocol version not supported"
	httpProbe      = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
	// http2Probe is the HTTP/2 client preface and an empty SETTINGS frame.
	http2Probe = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"
)

// tls13TicketKey is the session ticket key the QUIC listener under test
// shares with the permissive one that issues the ticket offered to it.
var tls13TicketKey = [32]byte{'t', 'l', 's', '1', '3'}

// tcpListener is one TLS-over-TCP listener under test. probe is a request
// the listener answers with at least one byte.
type tcpListener struct {
	name  string
	addr  string
	alpn  string
	probe string
}

func TestTLS13_ListenersRefuseTLS12(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	tls12 := clientConfig(bundle)
	tls12.MinVersion, tls12.MaxVersion = tls.VersionTLS12, tls.VersionTLS12

	// Control: a listener that still allows TLS 1.2 serves this client, so
	// the version is all the listeners below can refuse.
	permissive := bundle.ServerTLSConfig()
	permissive.MinVersion = tls.VersionTLS12
	control := tcpListener{name: "control", addr: startHTTPS(t, permissive, nil), probe: httpProbe}
	state, err := probeTCP(t, control, tls12)
	require.NoError(t, err)
	require.Equal(t, uint16(tls.VersionTLS12), state.Version)

	for _, l := range startTCPListeners(t, bundle) {
		t.Run(l.name, func(t *testing.T) {
			_, err := probeTCP(t, l, tls12)
			require.ErrorContains(t, err, versionRefused)

			state, err := probeTCP(t, l, clientConfig(bundle))
			require.NoError(t, err, "a TLS 1.3 client is served")
			require.Equal(t, uint16(tls.VersionTLS13), state.Version)
		})
	}
}

func TestTLS13_ListenersResumeNoSession(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	control := tcpListener{name: "control", addr: startHTTPS(t, resumingServerConfig(bundle), nil), probe: httpProbe}

	for _, l := range startTCPListeners(t, bundle) {
		t.Run(l.name, func(t *testing.T) {
			cfg := clientConfig(bundle)
			cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)
			// The control negotiates the listener's protocol: a ticket is
			// offered with it.
			control := control
			if l.alpn != "" {
				server := resumingServerConfig(bundle)
				server.NextProtos = []string{l.alpn}
				control = tcpListener{name: "control", addr: startHTTPS(t, server, nil), alpn: l.alpn, probe: l.probe}
			}
			_, err := probeTCP(t, control, cfg)
			require.NoError(t, err)
			state, err := probeTCP(t, control, cfg)
			require.NoError(t, err)
			require.True(t, state.DidResume, "control: this client resumes when the server allows it")

			_, held := cfg.ClientSessionCache.Get(tls13ServerName)
			require.True(t, held, "the client holds a ticket to offer")
			state, err = probeTCP(t, l, cfg)
			require.NoError(t, err)
			require.False(t, state.DidResume, "an offered ticket gets a full handshake")

			// With an empty cache, the listener's own answer leaves no
			// ticket behind.
			cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)
			_, err = probeTCP(t, l, cfg)
			require.NoError(t, err)
			_, held = cfg.ClientSessionCache.Get(tls13ServerName)
			require.False(t, held, "the listener issued a session ticket")
		})
	}
}

// TestTLS13_QUICListenerRefusesTicketAndEarlyData covers the daemon's QUIC
// listener. QUIC has no TLS 1.2 to refuse; what is left is the ticket and the
// early data sent with it.
func TestTLS13_QUICListenerRefusesTicketAndEarlyData(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	cfg := clientConfig(bundle)
	cfg.NextProtos = []string{quicwire.ALPNProtocol}
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)

	// Two permissive listeners share only the ticket key, as the daemon's
	// does: the ticket of the first is good for early data on the second.
	dialQUICEarly(t, startQUICTicketServer(t, bundle), cfg)
	state, rejected := dialQUICEarly(t, startQUICTicketServer(t, bundle), cfg)
	require.True(t, state.TLS.DidResume, "control: the ticket resumes")
	require.True(t, state.Used0RTT, "control: early data is accepted")
	require.False(t, rejected)

	state, rejected = dialQUICEarly(t, startDaemon(t, bundle).QUICListenAddr(), cfg)
	require.True(t, rejected, "the listener refuses early data")
	require.False(t, state.Used0RTT)
	require.False(t, state.TLS.DidResume, "an offered ticket gets a full handshake")
	require.Equal(t, uint16(tls.VersionTLS13), state.TLS.Version)
}

func TestTLS13_ClientsRefuseATLS12Server(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	var served atomic.Int64
	server := bundle.ServerTLSConfig()
	server.MinVersion, server.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	server.NextProtos = []string{"h2", "http/1.1"}
	addr := startHTTPS(t, server, &served)

	// Control: the server serves a client that accepts TLS 1.2.
	tls12 := clientConfig(bundle)
	tls12.MinVersion = tls.VersionTLS12
	_, err := probeTCP(t, tcpListener{addr: addr, probe: httpProbe}, tls12)
	require.NoError(t, err)
	require.Equal(t, int64(1), served.Swap(0))

	for name, option := range map[string]platform.Option{
		"rest": platform.WithRESTAddr(addr),
		"grpc": platform.WithGRPCAddr(addr),
		"mcp":  platform.WithMCPAddr(addr),
	} {
		protocol := map[string]platform.Protocol{
			"rest": platform.ProtocolREST,
			"grpc": platform.ProtocolGRPC,
			"mcp":  platform.ProtocolMCP,
		}[name]
		t.Run("sdk "+name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), tls13Timeout)
			defer cancel()
			// The caller's configuration asks for TLS 1.2; the SDK raises it.
			client, err := platform.NewClient(ctx, option,
				platform.WithOnlyProtocol(protocol),
				platform.WithTLSConfig(tls12.Clone()),
				platform.WithTimeout(tls13Timeout))
			if err == nil {
				defer func() { _ = client.Close() }()
				err = client.Ping(ctx)
			}
			require.ErrorContains(t, err, versionRefused)
			require.Zero(t, served.Load(), "a request reached the TLS 1.2 server")
		})
	}

	t.Run("equipment", func(t *testing.T) {
		transport := bmc.NewTLS13Transport(tls12.Clone())
		defer transport.CloseIdleConnections()
		resp, err := (&http.Client{Transport: transport, Timeout: tls13Timeout}).Get("https://" + addr)
		if err == nil {
			_ = resp.Body.Close()
		}
		var refused bmc.ErrTLS13Required
		require.True(t, errors.As(err, &refused), "want ErrTLS13Required, got %v", err)
		require.Equal(t, addr, refused.Address)
		require.Zero(t, served.Load(), "a request reached the TLS 1.2 server")
	})
}

// clientConfig is a client the listeners accept: it trusts the bundle's CA,
// presents its client certificate and offers TLS 1.3.
func clientConfig(bundle *testutil.TestTLSBundle) *tls.Config {
	return &tls.Config{
		ServerName:   tls13ServerName,
		RootCAs:      bundle.CAPool,
		Certificates: []tls.Certificate{bundle.ClientCert},
		MinVersion:   tls.VersionTLS13,
	}
}

// resumingServerConfig checks client certificates and issues session tickets.
func resumingServerConfig(bundle *testutil.TestTLSBundle) *tls.Config {
	cfg := bundle.ServerTLSConfig()
	cfg.SessionTicketsDisabled = false
	return cfg
}

// probeTCP dials l, sends its probe and reads the first byte of the answer.
// In TLS 1.3 the client finishes first: only an answer proves that the server
// accepted the handshake, and any session ticket arrives before it.
func probeTCP(t *testing.T, l tcpListener, cfg *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	cfg = cfg.Clone()
	if l.alpn != "" {
		cfg.NextProtos = []string{l.alpn}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: tls13Timeout}, "tcp", l.addr, cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(tls13Timeout)))
	if _, err := io.WriteString(conn, l.probe); err != nil {
		return tls.ConnectionState{}, err
	}
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		return tls.ConnectionState{}, err
	}
	return conn.ConnectionState(), nil
}

// startHTTPS serves cfg on loopback and counts the requests in served.
func startHTTPS(t *testing.T, cfg *tls.Config, served *atomic.Int64) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if served != nil {
			served.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelDebug)
	srv.TLS = cfg
	for _, proto := range cfg.NextProtos {
		srv.EnableHTTP2 = srv.EnableHTTP2 || proto == "h2"
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// startTCPListeners starts every TLS-over-TCP listener of platformd and
// gatewayd, each checking client certificates.
func startTCPListeners(t *testing.T, bundle *testutil.TestTLSBundle) []tcpListener {
	t.Helper()
	d := startDaemon(t, bundle)
	return []tcpListener{
		{name: "platformd rest", addr: d.RESTListenAddr(), probe: httpProbe},
		{name: "platformd grpc", addr: d.GRPCListenAddr(), alpn: "h2", probe: http2Probe},
		{name: "platformd mcp", addr: d.MCPListenAddr(), probe: httpProbe},
		{name: "gatewayd proxy", addr: startGatewayProxy(t, bundle), probe: httpProbe},
		{name: "gatewayd vpn admission", addr: startAdmissionListener(t, bundle), probe: httpProbe},
	}
}

// startDaemon starts a daemon that serves REST, gRPC, MCP and QUIC with
// mutual TLS.
func startDaemon(t *testing.T, bundle *testutil.TestTLSBundle) *apidaemon.Daemon {
	t.Helper()
	// A socket path has a length limit that t.TempDir can exceed.
	dir, err := os.MkdirTemp("", "tls13")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	config := apidaemon.DefaultConfig()
	config.SkipIAMValidation = true
	config.SocketPath = filepath.Join(dir, "d.sock")
	config.GRPCSocketPath = config.SocketPath
	config.SocketGroup = ""
	config.TLSCertificate = &bundle.ServerCert
	config.EnableMTLS = true
	config.MTLSClientCAPool = bundle.CAPool
	config.CAService = unusedCA{}
	config.EnableREST = true
	config.RESTListenAddr = freeAddr(t)
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = freeAddr(t)
	config.EnableMCP = true
	config.MCPConfig = apidaemon.DefaultMCPConfig()
	config.MCPConfig.HTTPAddr = freeAddr(t)
	config.EnableQUIC = true
	config.QUICListenAddr = "127.0.0.1:0"
	config.QUICConfig = apiquic.DefaultServerConfig()
	config.QUICConfig.TLSConfig = &tls.Config{
		Certificates: []tls.Certificate{bundle.ServerCert},
		NextProtos:   []string{quicwire.ALPNProtocol},
		MinVersion:   tls.VersionTLS13,
	}
	config.QUICConfig.TLSConfig.SetSessionTicketKeys([][32]byte{tls13TicketKey})

	d, err := apidaemon.New(config)
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), tls13Timeout)
		defer cancel()
		if err := d.Stop(ctx); err != nil {
			t.Errorf("stop daemon: %v", err)
		}
	})
	return d
}

// startGatewayProxy starts the reverse proxy as gatewayd builds it, with one
// route that asks for a client certificate.
func startGatewayProxy(t *testing.T, bundle *testutil.TestTLSBundle) string {
	t.Helper()
	dir := t.TempDir()
	key, err := x509.MarshalPKCS8PrivateKey(bundle.ServerCert.PrivateKey)
	require.NoError(t, err)
	var chain bytes.Buffer
	for _, der := range bundle.ServerCert.Certificate {
		require.NoError(t, pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	files := proxysvc.TLSConfig{
		CertFile:     filepath.Join(dir, "server.pem"),
		KeyFile:      filepath.Join(dir, "server-key.pem"),
		ClientCAFile: filepath.Join(dir, "ca.pem"),
	}
	require.NoError(t, os.WriteFile(files.CertFile, chain.Bytes(), 0o600))
	require.NoError(t, os.WriteFile(files.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0o600))
	require.NoError(t, os.WriteFile(files.ClientCAFile, bundle.CACertPEM, 0o600))

	handler, err := gatewaycmd.BuildProxyHandler(&proxysvc.Config{
		Enabled:   true,
		TLS:       files,
		Listeners: []proxysvc.ListenerConfig{{ID: "tls13", Address: "127.0.0.1:0"}},
		Routes: []proxysvc.RouteConfig{{
			ID:         "mtls",
			PathPrefix: "/mtls",
			PoolID:     "backend",
			Auth:       proxysvc.AuthConfig{Mode: proxy.AuthModeMTLS},
		}},
		Pools: []proxysvc.PoolConfig{{
			ID:       "backend",
			Backends: []proxysvc.BackendConfig{{URL: "http://127.0.0.1:1"}},
		}},
	}, nil, nil, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.NoError(t, handler.Start(context.Background()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), tls13Timeout)
		defer cancel()
		if err := handler.Stop(ctx); err != nil {
			t.Errorf("stop gateway proxy: %v", err)
		}
	})
	listeners := handler.HealthSnapshot().Engine.Listeners
	require.Len(t, listeners, 1)
	return listeners[0].BoundAddress
}

// The daemon and the admission listener's service need their dependencies
// present. No test here gets past the handshake to a verb, so none of them is
// ever called.
type (
	unusedCA struct {
		quicbaasca.CACertificateAuthority
	}
	unusedIdentity  struct{ vpn.IdentityPolicy }
	unusedVerifier  struct{ vpn.Verifier }
	unusedPosture   struct{ vpn.PostureEvaluator }
	unusedFactors   struct{ vpn.FactorVerifier }
	unusedDataPlane struct{ vpn.DataPlane }
	unusedIPAM      struct{ ipam.Allocator }
	unusedAudit     struct{ calleradmission.Auditor }
)

// bundleCAs is the device-identity anchor of the admission listener.
type bundleCAs struct{ pool *x509.CertPool }

func (b bundleCAs) CAPool(context.Context) (*x509.CertPool, error) { return b.pool, nil }

// startAdmissionListener starts the gateway's remote-access admission
// listener.
func startAdmissionListener(t *testing.T, bundle *testutil.TestTLSBundle) string {
	t.Helper()
	host, portText, err := net.SplitHostPort(freeAddr(t))
	require.NoError(t, err)
	port, err := strconv.Atoi(portText)
	require.NoError(t, err)

	service, err := vpn.New(vpn.Deps{
		Identity:   unusedIdentity{},
		Verifier:   unusedVerifier{},
		Posture:    unusedPosture{},
		Factors:    unusedFactors{},
		IPAM:       unusedIPAM{},
		DataPlanes: map[vpn.DataPlaneKind]vpn.DataPlane{vpn.DataPlaneMASQUE: unusedDataPlane{}},
		Leases:     vpn.NewMemoryLeaseStore(),
		Audit:      unusedAudit{},
		Logger:     slog.New(slog.DiscardHandler),
	}, vpn.Config{
		Listener:   vpn.ListenerConfig{BindHost: host, Port: port},
		Pool:       "vpn-clients",
		DataPlanes: []vpn.DataPlaneKind{vpn.DataPlaneMASQUE},
		AllowTo:    []string{"management"},
		MASQUE: vpn.MASQUESettings{
			Template: "https://gw.example:4433/.well-known/masque/ip/",
			Routes:   []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")},
		},
	})
	require.NoError(t, err)
	listener, err := vpn.NewAdmissionListener(service, vpn.ListenerDeps{
		Certificate: bundle.ServerCert,
		ClientCAs:   bundleCAs{pool: bundle.CAPool},
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	if err := listener.Start(ctx); err != nil {
		cancel()
		t.Fatalf("start admission listener: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		<-listener.Done()
	})
	return listener.Addr().String()
}

// startQUICTicketServer starts an echo listener that issues session tickets
// under tls13TicketKey and accepts early data.
func startQUICTicketServer(t *testing.T, bundle *testutil.TestTLSBundle) string {
	t.Helper()
	cfg := resumingServerConfig(bundle)
	cfg.NextProtos = []string{quicwire.ALPNProtocol}
	cfg.SetSessionTicketKeys([][32]byte{tls13TicketKey})
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", cfg, &quic.Config{Allow0RTT: true})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})
	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					return
				}
				_, _ = io.Copy(stream, stream)
				_ = stream.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// dialQUICEarly dials addr and writes at once, as early data when cfg's cache
// holds a ticket. It returns the state of the completed connection and
// whether the server refused the early data.
func dialQUICEarly(t *testing.T, addr string, cfg *tls.Config) (quic.ConnectionState, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), tls13Timeout)
	defer cancel()
	conn, err := quic.DialAddrEarly(ctx, addr, cfg, &quic.Config{})
	require.NoError(t, err)
	defer func() { _ = conn.CloseWithError(0, "") }()

	stream, err := conn.OpenStream()
	if err == nil {
		_, err = stream.Write([]byte("ping"))
	}
	if err == nil {
		_ = stream.Close()
		// The echo comes after the handshake, with any session ticket.
		_, err = io.ReadAll(stream)
	}
	rejected := errors.Is(err, quic.Err0RTTRejected)
	if rejected {
		conn, err = conn.NextConnection(ctx)
	}
	require.NoError(t, err)
	select {
	case <-conn.HandshakeComplete():
	case <-ctx.Done():
		t.Fatalf("handshake with %s: %v", addr, ctx.Err())
	}
	return conn.ConnectionState(), rejected
}

// freeAddr returns a loopback address whose port was free a moment ago, for
// the listeners that report their configured address and not the bound one.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}
