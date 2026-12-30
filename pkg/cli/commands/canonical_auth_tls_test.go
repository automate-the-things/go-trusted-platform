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

package commands

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
)

// writeAuthTestCertificate writes a self-signed certificate and its key as
// PEM files and returns both paths. The certificate carries dnsNames only.
func writeAuthTestCertificate(t *testing.T, dnsNames ...string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "quicbaas test CA"},
		DNSNames:              dnsNames,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certPath, keyPath
}

func authFlags(c *cli.Context) *cli.CommonFlags {
	return &cli.CommonFlags{GetContext: func() (*cli.Context, error) { return c, nil }}
}

// The quicbaas SDK refuses to build a client without TLS, so the default
// factory returns a client only if the context's TLS files reach the SDK.
func TestDefaultAuthClientFactory_UsesTheContextTLSFiles(t *testing.T) {
	certPath, keyPath := writeAuthTestCertificate(t)
	tests := []struct {
		name string
		ctx  *cli.Context
	}{
		{"local, CA only", &cli.Context{Type: cli.ContextTypeLocal, Local: &cli.LocalContext{QuicBaaSCACert: certPath}}},
		{"local, mutual TLS", &cli.Context{Type: cli.ContextTypeLocal, Local: &cli.LocalContext{
			QuicBaaSCACert: certPath, QuicBaaSClientCert: certPath, QuicBaaSClientKey: keyPath,
		}}},
		{"remote, CA only", &cli.Context{Type: cli.ContextTypeRemote, Remote: &cli.RemoteContext{
			Server: "platform.example.com:10443", CACert: certPath,
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLATFORMCTL_QUICBAAS_ADDR", "")

			svc, err := defaultAuthClientFactory(context.Background(), authFlags(tt.ctx))

			require.NoError(t, err)
			require.NotNil(t, svc)
			require.NoError(t, svc.Close())
		})
	}
}

func TestQuicbaasTLSConfig_PresentsTheClientCertificate(t *testing.T) {
	certPath, keyPath := writeAuthTestCertificate(t)

	cfg, err := quicbaasTLSConfig(authFlags(&cli.Context{Type: cli.ContextTypeRemote, Remote: &cli.RemoteContext{
		CACert: certPath, ClientCert: certPath, ClientKey: keyPath,
	}}))

	require.NoError(t, err)
	assert.Len(t, cfg.Certificates, 1)
	assert.NotNil(t, cfg.RootCAs)
	assert.False(t, cfg.InsecureSkipVerify)
}

// authTestServerName is the only name in the server certificate of the
// handshake tests. The clients dial 127.0.0.1, which it does not cover.
const authTestServerName = "quicbaas.example.com"

// handshakeAsRemoteContext completes one TLS 1.3 handshake between a loopback
// server that presents certPath and a client configured from remote. It
// returns the client's error, or else the server's.
func handshakeAsRemoteContext(
	t *testing.T, certPath, keyPath string, clientAuth tls.ClientAuthType, remote *cli.RemoteContext,
) error {
	t.Helper()
	clientConfig, err := quicbaasTLSConfig(authFlags(&cli.Context{Type: cli.ContextTypeRemote, Remote: remote}))
	require.NoError(t, err)
	require.False(t, clientConfig.InsecureSkipVerify)

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	require.NoError(t, err)
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, listener.Close()) }()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		server := tls.Server(conn, &tls.Config{
			Certificates: []tls.Certificate{cert}, ClientAuth: clientAuth, MinVersion: tls.VersionTLS13,
		})
		err = server.HandshakeContext(ctx)
		_ = conn.Close()
		serverErr <- err
	}()

	conn, err := (&tls.Dialer{Config: clientConfig}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	return <-serverErr
}

func TestQuicbaasTLSConfig_VerifiesTheServerNameWithTheCAAlone(t *testing.T) {
	certPath, keyPath := writeAuthTestCertificate(t, authTestServerName)
	remote := &cli.RemoteContext{CACert: certPath}

	var hostnameErr x509.HostnameError
	require.ErrorAs(t, handshakeAsRemoteContext(t, certPath, keyPath, tls.NoClientCert, remote), &hostnameErr)

	remote.ServerName = authTestServerName
	require.NoError(t, handshakeAsRemoteContext(t, certPath, keyPath, tls.NoClientCert, remote))
}

func TestQuicbaasTLSConfig_VerifiesTheServerNameWithAClientCertificate(t *testing.T) {
	certPath, keyPath := writeAuthTestCertificate(t, authTestServerName)
	remote := &cli.RemoteContext{CACert: certPath, ClientCert: certPath, ClientKey: keyPath}

	var hostnameErr x509.HostnameError
	require.ErrorAs(t, handshakeAsRemoteContext(t, certPath, keyPath, tls.RequireAnyClientCert, remote), &hostnameErr)

	remote.ServerName = authTestServerName
	require.NoError(t, handshakeAsRemoteContext(t, certPath, keyPath, tls.RequireAnyClientCert, remote))
}

func TestDefaultAuthClientFactory_RefusesMissingOrBadTLSFiles(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.crt")
	notPEM := filepath.Join(t.TempDir(), "bad.crt")
	require.NoError(t, os.WriteFile(notPEM, []byte("not PEM"), 0o600))
	local := func(l *cli.LocalContext) *cli.CommonFlags {
		return authFlags(&cli.Context{Type: cli.ContextTypeLocal, Local: l})
	}
	tests := []struct {
		name  string
		flags *cli.CommonFlags
		want  any
	}{
		{"no flags", nil, new(platform.ErrQuicBaaSTLSNotConfigured)},
		{"no TLS files", local(&cli.LocalContext{}), new(platform.ErrQuicBaaSTLSNotConfigured)},
		{"unreadable CA", local(&cli.LocalContext{QuicBaaSCACert: missing}), new(cli.ErrTLSCACertLoadFailed)},
		{"CA is not PEM", local(&cli.LocalContext{QuicBaaSCACert: notPEM}), new(cli.ErrTLSCACertInvalid)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLATFORMCTL_QUICBAAS_ADDR", "")

			svc, err := defaultAuthClientFactory(context.Background(), tt.flags)

			require.ErrorAs(t, err, tt.want)
			assert.Nil(t, svc)
		})
	}
}

// A local context's quicbaas_addr replaces the default socket, and the
// environment variable wins over both.
func TestResolveQuicBaaSAddress_UsesTheLocalContextAddress(t *testing.T) {
	tests := []struct {
		name     string
		env      string
		addr     string
		wantAddr string
		wantOpts int
	}{
		{name: "socket", addr: "/tmp/custom.sock", wantAddr: "/tmp/custom.sock", wantOpts: 1},
		{name: "host and port select gRPC", addr: "q.example:9000", wantAddr: "q.example:9000", wantOpts: 0},
		{name: "unset uses the default socket", wantAddr: cli.DefaultQuicBaaSSocketPath, wantOpts: 1},
		{name: "environment wins", env: "/tmp/env.sock", addr: "/tmp/custom.sock", wantAddr: "/tmp/env.sock", wantOpts: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLATFORMCTL_QUICBAAS_ADDR", tt.env)

			addr, opts, err := resolveQuicBaaSAddress(authFlags(&cli.Context{
				Type: cli.ContextTypeLocal, Local: &cli.LocalContext{QuicBaaSAddr: tt.addr},
			}))

			require.NoError(t, err)
			assert.Equal(t, tt.wantAddr, addr)
			assert.Len(t, opts, tt.wantOpts)
		})
	}
}
