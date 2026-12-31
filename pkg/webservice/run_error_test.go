package webservice

import (
	"context"
	"crypto/tls"
	"net"
	"syscall"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
	restattestation "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/attestation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runErrorConfig is an edge web service on loopback that mounts one virtual
// host, so its route table is not refused.
func runErrorConfig(t *testing.T, port, tlsPort int) *v1.Config {
	t.Helper()
	cfg := edgeConfig(v1.VirtualHost{Hosts: []string{"app.example.com"}, Home: t.TempDir()})
	cfg.BindHost = "127.0.0.1"
	cfg.Port = port
	cfg.TLSPort = tlsPort
	return cfg
}

func newRunErrorServer(t *testing.T, cfg *v1.Config, ca trustedca.CACertificateAuthority) (*WebServerV1, error) {
	t.Helper()
	return NewWebServerV1(context.Background(), false, newTestLogger(), ca, nil, cfg,
		runErrorRegistry{}, &xkmssdk.KeyAttributes{})
}

// runErrorRegistry serves neither ACME nor tokens.
type runErrorRegistry struct{ jwtRegistry964 }

func (runErrorRegistry) ACMERestService() trustedca.ACMERestServicer      { return nil }
func (runErrorRegistry) AttestationReporting() *restattestation.Reporting { return nil }

// TestNewWebServerV1_ReturnsConfigErrors pins that a web service that cannot
// be built is returned as an error: the process goes on to its own stop.
func TestNewWebServerV1_ReturnsConfigErrors(t *testing.T) {
	t.Run("no CA", func(t *testing.T) {
		server, err := newRunErrorServer(t, runErrorConfig(t, 80, 0), nil)
		require.ErrorIs(t, err, trustedca.CAErrNotInitialized)
		assert.Nil(t, server)
	})
	t.Run("unknown surface", func(t *testing.T) {
		cfg := runErrorConfig(t, 80, 0)
		cfg.Surface = "nope"
		server, err := newRunErrorServer(t, cfg, &fakeTLSCA964{})
		var want *ErrUnknownSurface
		require.ErrorAs(t, err, &want)
		assert.Nil(t, server)
	})
	t.Run("plaintext off the host", func(t *testing.T) {
		cfg := runErrorConfig(t, 80, 0)
		cfg.BindHost = "0.0.0.0"
		server, err := newRunErrorServer(t, cfg, &fakeTLSCA964{})
		var want *ErrPlaintextExposure
		require.ErrorAs(t, err, &want)
		assert.Nil(t, server)
	})
}

// TestRun_ReturnsListenerErrors pins that a listener that cannot start ends
// Run with its error, and that Shutdown afterwards releases what did start.
func TestRun_ReturnsListenerErrors(t *testing.T) {
	occupyTCP := func(t *testing.T) int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = l.Close() })
		return l.Addr().(*net.TCPAddr).Port
	}
	occupyUDP := func(t *testing.T) int {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	withCert := func(t *testing.T) *fakeTLSCA964 {
		return &fakeTLSCA964{config: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{newCert964(t, "web-964")},
		}}
	}
	run := func(t *testing.T, cfg *v1.Config, ca *fakeTLSCA964, protocol string) error {
		server, err := newRunErrorServer(t, cfg, ca)
		require.NoError(t, err)
		err = server.Run()
		server.Shutdown()
		select {
		case <-server.Ready():
			t.Error("ready without its listener")
		default:
		}
		var failed *listenerError
		require.ErrorAs(t, err, &failed)
		assert.Equal(t, protocol, failed.Protocol)
		assert.Equal(t, cfg.Name, failed.Service)
		return err
	}

	t.Run("plaintext port in use", func(t *testing.T) {
		err := run(t, runErrorConfig(t, occupyTCP(t), 0), &fakeTLSCA964{}, "HTTP")
		require.ErrorIs(t, err, syscall.EADDRINUSE)
	})
	t.Run("TLS port in use releases the HTTP/3 socket", func(t *testing.T) {
		port := occupyTCP(t)
		err := run(t, runErrorConfig(t, 0, port), withCert(t), "HTTPS")
		require.ErrorIs(t, err, syscall.EADDRINUSE)
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		require.NoError(t, err)
		require.NoError(t, c.Close())
	})
	t.Run("HTTP/3 port in use", func(t *testing.T) {
		err := run(t, runErrorConfig(t, 0, occupyUDP(t)), withCert(t), "HTTP/3")
		require.ErrorIs(t, err, syscall.EADDRINUSE)
	})
	t.Run("no TLS configuration", func(t *testing.T) {
		refused := errCA964{reason: "no certificate"}
		err := run(t, runErrorConfig(t, 0, occupyTCP(t)), &fakeTLSCA964{err: refused}, "HTTPS")
		require.ErrorIs(t, err, refused)
	})
	t.Run("ready with every listener bound", func(t *testing.T) {
		server, err := newRunErrorServer(t, runErrorConfig(t, freeTCPUDP(t), freeTCPUDP(t)), withCert(t))
		require.NoError(t, err)
		ended := make(chan error, 1)
		go func() { ended <- server.Run() }()
		select {
		case <-server.Ready():
		case err := <-ended:
			t.Fatalf("Run ended: %v", err)
		}
		for _, port := range []int{server.config.Port, server.config.TLSPort} {
			_, err := net.Listen("tcp", server.listener(port).Address())
			require.ErrorIs(t, err, syscall.EADDRINUSE)
		}
		_, err = net.ListenPacket("udp", server.listener(server.config.TLSPort).Address())
		require.ErrorIs(t, err, syscall.EADDRINUSE)
		server.Shutdown()
		require.NoError(t, <-ended)
	})
}

// freeTCPUDP returns a loopback port free for TCP and for UDP.
func freeTCPUDP(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, l.Close()) }()
	c, err := net.ListenPacket("udp", l.Addr().String())
	require.NoError(t, err)
	require.NoError(t, c.Close())
	return l.Addr().(*net.TCPAddr).Port
}
