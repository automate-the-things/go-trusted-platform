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

// client_tls13_test.go: every configuration the push client dials with, built
// or supplied, speaks TLS 1.3 only (#3471).

package push

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

func TestClient_BuiltTLSConfigsRefuseATLS12Server(t *testing.T) {
	client, err := NewClient(DefaultClientConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	t.Run("HTTP transport", func(t *testing.T) {
		tr, ok := client.httpClient.Transport.(*http.Transport)
		require.True(t, ok)
		requireRefusesTLS12Server(t, tr.TLSClientConfig)
	})
	t.Run("gRPC default", func(t *testing.T) {
		cfg, err := client.grpcTLSConfig(&PushTarget{})
		require.NoError(t, err)
		requireRefusesTLS12Server(t, cfg)
	})
	t.Run("target auth", func(t *testing.T) {
		cfg, err := client.buildTLSConfig(&AuthConfig{})
		require.NoError(t, err)
		requireRefusesTLS12Server(t, cfg)
	})
	t.Run("from files", func(t *testing.T) {
		cfg, err := LoadTLSConfigFromFiles("", "", "")
		require.NoError(t, err)
		requireRefusesTLS12Server(t, cfg)
	})
}

// TestClient_SuppliedTLSConfigsKeepTheTLS13Floor: a configuration the caller
// supplies, with no floor or a TLS 1.2 one, pushes to a TLS 1.3 peer and never
// completes a handshake with a peer that stops at TLS 1.2, over both
// transports and through every way in. The caller's value is not changed.
func TestClient_SuppliedTLSConfigsKeepTheTLS13Floor(t *testing.T) {
	type wiring struct {
		name       string
		transports []TransportType
		wire       func(cfg *tls.Config, client *ClientConfig, target *PushTarget) []ClientOption
	}
	both := []TransportType{TransportHTTP, TransportGRPC}
	wirings := []wiring{
		{"WithTLSConfig", both, func(cfg *tls.Config, _ *ClientConfig, _ *PushTarget) []ClientOption {
			return []ClientOption{WithTLSConfig(cfg)}
		}},
		{"ClientConfig.TLSConfig", both, func(cfg *tls.Config, client *ClientConfig, _ *PushTarget) []ClientOption {
			client.TLSConfig = cfg
			return nil
		}},
		{"WithHTTPClient", []TransportType{TransportHTTP}, func(cfg *tls.Config, _ *ClientConfig, _ *PushTarget) []ClientOption {
			return []ClientOption{WithHTTPClient(&http.Client{Transport: &http.Transport{TLSClientConfig: cfg}})}
		}},
		{"WithHTTPClient and WithTLSConfig", []TransportType{TransportHTTP}, func(cfg *tls.Config, _ *ClientConfig, _ *PushTarget) []ClientOption {
			return []ClientOption{WithHTTPClient(&http.Client{}), WithTLSConfig(cfg)}
		}},
		// The HTTP transport never reads the target's TLS configuration.
		{"AuthConfig.TLSConfig", []TransportType{TransportGRPC}, func(cfg *tls.Config, _ *ClientConfig, target *PushTarget) []ClientOption {
			target.Auth = &AuthConfig{TLSConfig: cfg}
			return nil
		}},
	}

	for _, w := range wirings {
		for _, transport := range w.transports {
			for floorName, floor := range map[string]uint16{"no floor": 0, "a TLS 1.2 floor": tls.VersionTLS12} {
				t.Run(w.name+"/"+transport.String()+"/"+floorName, func(t *testing.T) {
					push := func(peerMax uint16) (*tlsPeer, *PushResult, error) {
						t.Helper()
						peer := newTLSPeer(t, peerMax)
						supplied := &tls.Config{RootCAs: peer.roots(), MinVersion: floor}
						config := DefaultClientConfig()
						retry := DefaultRetryConfig()
						retry.MaxAttempts = 2
						retry.InitialBackoff = time.Millisecond
						config.Retry = retry
						target := &PushTarget{
							ID: "peer", Endpoint: peer.endpoint(transport), Transport: transport, Enabled: true,
						}
						client, err := NewClient(config, w.wire(supplied, config, target)...)
						require.NoError(t, err)
						t.Cleanup(func() { _ = client.Close() })
						result, err := client.Push(t.Context(), target, &PushRequest{
							Payload: []byte("{}"), ContentType: "application/json",
						})
						require.Equal(t, floor, supplied.MinVersion, "the caller's configuration was changed")
						if transport == TransportGRPC && peerMax == tls.VersionTLS13 {
							requireGRPCHandshake(t, client, target, peer)
						}
						return peer, result, err
					}

					peer, result, err := push(tls.VersionTLS12)
					var refused bmc.ErrTLS13Required
					require.ErrorAs(t, err, &refused)
					require.Equal(t, peer.server.Listener.Addr().String(), refused.Address)
					require.Equal(t, 1, result.Attempts, "a refused peer was tried again")
					require.Zero(t, peer.negotiated.Load(), "a handshake completed below TLS 1.3")

					peer, _, err = push(tls.VersionTLS13)
					require.Equal(t, uint32(tls.VersionTLS13), peer.negotiated.Load())
					if transport == TransportHTTP {
						require.NoError(t, err)
					} else {
						// The generic payload has no gRPC codec, so the call
						// fails, but after the connection is up: a connection
						// that failed is codes.Unavailable.
						require.Equal(t, codes.Internal, status.Code(err), "%v", err)
					}
				})
			}
		}
	}
}

// TestWithTLS13Floor_KeepsAStricterFloor: the floor is only ever raised, and
// an absent configuration stays absent.
func TestWithTLS13Floor_KeepsAStricterFloor(t *testing.T) {
	const stricter = tls.VersionTLS13 + 1
	require.Equal(t, uint16(stricter), withTLS13Floor(&tls.Config{MinVersion: stricter}).MinVersion)
	require.Nil(t, withTLS13Floor(nil))
}

// TestClient_RefusalNamesTheRedirectedPeer: when the target redirects to a peer
// without TLS 1.3, the error names that peer and not the target.
func TestClient_RefusalNamesTheRedirectedPeer(t *testing.T) {
	old := newTLSPeer(t, tls.VersionTLS12)
	target := httptest.NewServer(http.RedirectHandler(old.server.URL, http.StatusTemporaryRedirect))
	t.Cleanup(target.Close)
	client, err := NewClient(DefaultClientConfig(), WithRootCAs(old.roots()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	_, err = client.Push(t.Context(), &PushTarget{
		ID: "peer", Endpoint: target.URL, Transport: TransportHTTP, Enabled: true,
	}, &PushRequest{Payload: []byte("{}"), ContentType: "application/json"})
	var refused bmc.ErrTLS13Required
	require.ErrorAs(t, err, &refused)
	require.Equal(t, old.server.Listener.Addr().String(), refused.Address)
}

func TestPeerAddress(t *testing.T) {
	for host, want := range map[string]string{
		"verifier.example.com":      "verifier.example.com:443",
		"verifier.example.com:8443": "verifier.example.com:8443",
		"[2001:db8::1]":             "[2001:db8::1]:443",
	} {
		require.Equal(t, want, peerAddress(&url.URL{Host: host}))
	}
}

// roundTripperFunc is a transport that is not net/http's.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// TestNewClient_RefusesAnHTTPClientItCannotHoldToTLS13: a transport that does
// the TLS handshake itself, or hides it, is refused when the client is built.
func TestNewClient_RefusesAnHTTPClientItCannotHoldToTLS13(t *testing.T) {
	for name, transport := range map[string]http.RoundTripper{
		"another round tripper": roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return nil, net.ErrClosed
		}),
		"DialTLSContext": &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, net.ErrClosed
		}},
		"DialTLS": &http.Transport{DialTLS: func(string, string) (net.Conn, error) { //nolint:staticcheck // net/http still calls it
			return nil, net.ErrClosed
		}},
		"nil transport pointer": (*http.Transport)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewClient(DefaultClientConfig(), WithHTTPClient(&http.Client{Transport: transport}))
			var refused ErrTLSConfigFailed
			require.ErrorAs(t, err, &refused)
			require.Contains(t, refused.Reason, "TLS 1.3")
		})
	}
}

// TestNewClient_LeavesTheSuppliedHTTPClientUnchanged: the floor goes on a copy
// that keeps the caller's other settings, and the copy does not reuse a
// connection the supplied transport already holds below TLS 1.3.
func TestNewClient_LeavesTheSuppliedHTTPClientUnchanged(t *testing.T) {
	peer := newTLSPeer(t, tls.VersionTLS12)
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: peer.roots(), MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
		MaxIdleConns:      7,
	}
	t.Cleanup(transport.CloseIdleConnections)
	supplied := &http.Client{Transport: transport, Timeout: time.Minute}
	resp, err := supplied.Get(peer.server.URL)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, 2, resp.ProtoMajor)

	client, err := NewClient(DefaultClientConfig(), WithHTTPClient(supplied))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	require.Equal(t, time.Minute, client.httpClient.Timeout)
	used, ok := client.httpClient.Transport.(*http.Transport)
	require.True(t, ok)
	require.Equal(t, 7, used.MaxIdleConns)

	_, err = client.httpClient.Get(peer.server.URL) //nolint:bodyclose // the request is refused
	require.ErrorContains(t, err, "protocol version")

	require.Same(t, transport, supplied.Transport)
	require.Equal(t, uint16(tls.VersionTLS12), transport.TLSClientConfig.MinVersion)
}

// TestNewClient_DropsTheSuppliedHTTP2Upgrade: an upgrade function in the
// supplied transport may hand a request to a connection that transport already
// holds below TLS 1.3, so the copy does not call it and sets up its own HTTP/2.
func TestNewClient_DropsTheSuppliedHTTP2Upgrade(t *testing.T) {
	peer := newTLSPeer(t, tls.VersionTLS13)
	var upgraded atomic.Bool
	client, err := NewClient(DefaultClientConfig(), WithHTTPClient(&http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: peer.roots(), NextProtos: []string{"h2", "http/1.1"}},
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{
			"h2": func(string, *tls.Conn) http.RoundTripper {
				upgraded.Store(true)
				return roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, net.ErrClosed })
			},
		},
	}}))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	resp, err := client.httpClient.Get(peer.server.URL)
	require.False(t, upgraded.Load(), "the supplied transport's upgrade function was called")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, 2, resp.ProtoMajor)
	require.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
}

// TestNewClient_SuppliedHTTPClientKeepsHTTP2Off: an empty TLSNextProto map is
// how a caller turns HTTP/2 off, and the copy keeps it.
func TestNewClient_SuppliedHTTPClientKeepsHTTP2Off(t *testing.T) {
	peer := newTLSPeer(t, tls.VersionTLS13)
	client, err := NewClient(DefaultClientConfig(), WithHTTPClient(&http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: peer.roots()},
		TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
	}}))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	resp, err := client.httpClient.Get(peer.server.URL)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, 1, resp.ProtoMajor)
}

// requireGRPCHandshake completes the client's side of a handshake with peer
// through the credentials the client dials target with: the client accepts the
// peer's certificate and negotiates TLS 1.3.
func requireGRPCHandshake(t *testing.T, client *Client, target *PushTarget, peer *tlsPeer) {
	t.Helper()
	creds, err := client.grpcTransportCredentials(target)
	require.NoError(t, err)
	addr := peer.server.Listener.Addr().String()
	raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	require.NoError(t, err)
	defer func() { _ = raw.Close() }()
	_, info, err := creds.ClientHandshake(t.Context(), addr, raw)
	require.NoError(t, err)
	tlsInfo, ok := info.(credentials.TLSInfo)
	require.True(t, ok, "%T", info)
	require.True(t, tlsInfo.State.HandshakeComplete)
	require.Equal(t, uint16(tls.VersionTLS13), tlsInfo.State.Version)
}

// tlsPeer is a push target that records the TLS version of a completed
// handshake.
type tlsPeer struct {
	server     *httptest.Server
	negotiated atomic.Uint32
}

// newTLSPeer starts a peer that speaks TLS 1.2 up to maxVersion.
func newTLSPeer(t *testing.T, maxVersion uint16) *tlsPeer {
	t.Helper()
	peer := &tlsPeer{}
	peer.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	peer.server.EnableHTTP2 = true
	peer.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	peer.server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: maxVersion,
		VerifyConnection: func(state tls.ConnectionState) error {
			peer.negotiated.Store(uint32(state.Version))
			return nil
		},
	}
	peer.server.StartTLS()
	t.Cleanup(peer.server.Close)
	return peer
}

// roots trusts the peer's certificate.
func (p *tlsPeer) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.server.Certificate())
	return pool
}

// endpoint is the peer's address as a push target spells it.
func (p *tlsPeer) endpoint(transport TransportType) string {
	if transport == TransportGRPC {
		return "passthrough://peer/" + p.server.Listener.Addr().String()
	}
	return p.server.URL
}

// handshakeWithTLS12Server runs the client side of cfg against a server that
// speaks TLS 1.2 at most, over an in-memory pipe, and returns the client's
// handshake error. The server holds no certificate: a client that still
// offered TLS 1.2 would get past the version and fail on that instead, with
// another error.
func handshakeWithTLS12Server(t *testing.T, cfg *tls.Config) error {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	go func() {
		_ = tls.Server(server, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}).Handshake()
		_ = server.Close()
	}()
	cfg = cfg.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = "server.example.internal"
	}
	return tls.Client(client, cfg).Handshake()
}

// requireRefusesTLS12Server asserts that cfg refuses a server that speaks
// TLS 1.2 at most, on the protocol version.
func requireRefusesTLS12Server(t *testing.T, cfg *tls.Config) {
	t.Helper()
	require.NotNil(t, cfg)
	err := handshakeWithTLS12Server(t, cfg)
	require.Error(t, err)
	require.Contains(t, err.Error(), "protocol version")
}
