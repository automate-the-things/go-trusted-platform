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

package quicnet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// testPKI is an in-memory CA with one server and one client leaf.
type testPKI struct {
	pool   *x509.CertPool
	server tls.Certificate
	client tls.Certificate
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "quicnet test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leaf := func(serial int64, cn string, usage x509.ExtKeyUsage) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	return testPKI{
		pool:   pool,
		server: leaf(2, "plugin-unit", x509.ExtKeyUsageServerAuth),
		client: leaf(3, "agent", x509.ExtKeyUsageClientAuth),
	}
}

func (p testPKI) serverConfig() Config {
	return Config{Certificates: []tls.Certificate{p.server}, RootCAs: p.pool}
}

func (p testPKI) clientConfig() Config {
	return Config{Certificates: []tls.Certificate{p.client}, RootCAs: p.pool, ServerName: "localhost"}
}

// startListener listens on loopback and echoes every stream until the test ends.
func startListener(t *testing.T, cfg Config, hook func(*quic.ClientInfo)) *Listener {
	t.Helper()
	ln, err := listen("127.0.0.1:0", cfg, hook)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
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
				str, err := conn.AcceptStream(ctx)
				if err != nil {
					return
				}
				_, _ = io.Copy(str, str)
				_ = str.Close()
			}()
		}
	}()
	return ln
}

func echo(t *testing.T, conn *quic.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := str.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = str.Close()
	got, err := io.ReadAll(str)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "ping" {
		t.Fatalf("echo = %q, want ping", got)
	}
}

func dialCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestListener_HybridHandshake(t *testing.T) {
	pki := newTestPKI(t)
	ln := startListener(t, pki.serverConfig(), nil)
	addr := ln.Addr().String()

	conn, err := Dial(dialCtx(t), addr, pki.clientConfig())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.CloseWithError(0, "")
	if got := conn.ConnectionState().TLS.CurveID; got != tls.X25519MLKEM768 {
		t.Fatalf("CurveID = %v, want X25519MLKEM768", got)
	}
	if got := conn.ConnectionState().TLS.Version; got != tls.VersionTLS13 {
		t.Fatalf("TLS version = %x, want TLS 1.3", got)
	}
	echo(t, conn)

	// A client that offers only the classical group fails the handshake.
	classical, err := clientTLSConfig(pki.clientConfig())
	if err != nil {
		t.Fatal(err)
	}
	classical.CurvePreferences = []tls.CurveID{tls.X25519}
	if c, err := quic.DialAddr(dialCtx(t), addr, classical, &quic.Config{}); err == nil {
		_ = c.CloseWithError(0, "")
		t.Fatal("classical-only client completed the handshake")
	}
}

func TestListener_RetryAboveRate(t *testing.T) {
	pki := newTestPKI(t)
	var (
		mu       sync.Mutex
		verified []bool
	)
	cfg := pki.serverConfig()
	cfg.RetryAboveRate = 1
	ln := startListener(t, cfg, func(ci *quic.ClientInfo) {
		mu.Lock()
		verified = append(verified, ci.AddrVerified)
		mu.Unlock()
	})

	for i := 0; i < 3; i++ {
		conn, err := Dial(dialCtx(t), ln.Addr().String(), pki.clientConfig())
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		_ = conn.CloseWithError(0, "")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(verified) != 3 {
		t.Fatalf("ConnContext calls = %d, want 3", len(verified))
	}
	if verified[0] {
		t.Fatal("first attempt was sent a Retry below the rate")
	}
	for i, v := range verified[1:] {
		if !v {
			t.Fatalf("attempt %d above the rate was not address-verified by Retry", i+2)
		}
	}
}

// resumeUsed0RTT dials twice with a shared session cache and reports whether
// the second (resumed) connection used 0-RTT.
func resumeUsed0RTT(t *testing.T, pki testPKI, addr string) bool {
	t.Helper()
	tlsConf, err := clientTLSConfig(pki.clientConfig())
	if err != nil {
		t.Fatal(err)
	}
	tlsConf.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	qconf := &quic.Config{}

	first, err := quic.DialAddrEarly(dialCtx(t), addr, tlsConf, qconf)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	<-first.HandshakeComplete()
	echo(t, first) // the session ticket arrives with the 1-RTT data
	_ = first.CloseWithError(0, "")

	second, err := quic.DialAddrEarly(dialCtx(t), addr, tlsConf, qconf)
	if err != nil {
		t.Fatalf("resumed dial: %v", err)
	}
	defer second.CloseWithError(0, "")
	<-second.HandshakeComplete()
	if !second.ConnectionState().TLS.DidResume {
		t.Fatal("second connection did not resume the session")
	}
	return second.ConnectionState().Used0RTT
}

func TestListener_Refuses0RTT(t *testing.T) {
	pki := newTestPKI(t)

	t.Run("disabled", func(t *testing.T) {
		cfg := pki.serverConfig()
		cfg.Disable0RTT = true
		ln := startListener(t, cfg, nil)
		if resumeUsed0RTT(t, pki, ln.Addr().String()) {
			t.Fatal("0-RTT used with Disable0RTT set")
		}
	})
	t.Run("enabled", func(t *testing.T) {
		ln := startListener(t, pki.serverConfig(), nil)
		if !resumeUsed0RTT(t, pki, ln.Addr().String()) {
			t.Fatal("0-RTT not used without Disable0RTT")
		}
	})
}

func TestListener_RefusesSourceOverLimit(t *testing.T) {
	pki := newTestPKI(t)
	cfg := pki.serverConfig()
	cfg.PerSourceRate = 1
	cfg.PerSourceBurst = 1
	ln := startListener(t, cfg, nil)
	addr := ln.Addr().String()

	first, err := Dial(dialCtx(t), addr, pki.clientConfig())
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	defer first.CloseWithError(0, "")

	// Same IP, new source port: still over the per-source budget.
	if c, err := Dial(dialCtx(t), addr, pki.clientConfig()); err == nil {
		_ = c.CloseWithError(0, "")
		t.Fatal("second immediate dial from the same IP was accepted")
	}
}

func TestListener_RefusesPrefixOverLimit(t *testing.T) {
	pki := newTestPKI(t)
	cfg := pki.serverConfig()
	// No per-source limit: only the prefix bucket (127.0.0.0/24) refuses.
	cfg.PerPrefixRate = 0.001
	cfg.PerPrefixBurst = 1
	ln := startListener(t, cfg, nil)
	addr := ln.Addr().String()

	first, err := Dial(dialCtx(t), addr, pki.clientConfig())
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	defer first.CloseWithError(0, "")

	if c, err := Dial(dialCtx(t), addr, pki.clientConfig()); err == nil {
		_ = c.CloseWithError(0, "")
		t.Fatal("second dial from the same prefix was accepted")
	}
}

func TestListen_RefusesConfig(t *testing.T) {
	pki := newTestPKI(t)
	var cerr *ConfigError

	if _, err := Listen("127.0.0.1:0", Config{RootCAs: pki.pool}); !errors.As(err, &cerr) || cerr.Field != "Certificates" {
		t.Fatalf("empty Certificates: err = %v, want ConfigError on Certificates", err)
	}
	if _, err := Listen("127.0.0.1:0", Config{Certificates: []tls.Certificate{pki.server}}); !errors.As(err, &cerr) || cerr.Field != "RootCAs" {
		t.Fatalf("nil RootCAs: err = %v, want ConfigError on RootCAs", err)
	}
	if _, err := Dial(context.Background(), "127.0.0.1:1", Config{}); !errors.As(err, &cerr) {
		t.Fatalf("dial without RootCAs: err = %v, want ConfigError", err)
	}

	for _, tc := range []struct {
		name  string
		field string
		set   func(*Config)
	}{
		{"negative PerSourceRate", "PerSourceRate", func(c *Config) { c.PerSourceRate = -1 }},
		{"NaN PerSourceRate", "PerSourceRate", func(c *Config) { c.PerSourceRate = math.NaN() }},
		{"+Inf RetryAboveRate", "RetryAboveRate", func(c *Config) { c.RetryAboveRate = math.Inf(1) }},
		{"negative RetryAboveRate", "RetryAboveRate", func(c *Config) { c.RetryAboveRate = -0.5 }},
		{"NaN PerPrefixRate", "PerPrefixRate", func(c *Config) { c.PerPrefixRate = math.NaN() }},
		{"-Inf PerPrefixRate", "PerPrefixRate", func(c *Config) { c.PerPrefixRate = math.Inf(-1) }},
		{"PrefixBits4 33", "PrefixBits4", func(c *Config) { c.PrefixBits4 = 33 }},
		{"PrefixBits6 -1", "PrefixBits6", func(c *Config) { c.PrefixBits6 = -1 }},
	} {
		cfg := pki.serverConfig()
		tc.set(&cfg)
		ln, err := Listen("127.0.0.1:0", cfg)
		if err == nil {
			_ = ln.Close()
		}
		if !errors.As(err, &cerr) || cerr.Field != tc.field {
			t.Fatalf("%s: err = %v, want ConfigError on %s", tc.name, err, tc.field)
		}
	}
}

func TestDial_Disable0RTT(t *testing.T) {
	pki := newTestPKI(t)
	ln := startListener(t, pki.serverConfig(), nil) // 0-RTT enabled
	addr := ln.Addr().String()

	cfg := pki.clientConfig()
	cfg.Disable0RTT = true
	cfg.SessionCache = tls.NewLRUClientSessionCache(4)

	first, err := Dial(dialCtx(t), addr, cfg)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	echo(t, first) // the session ticket arrives with the 1-RTT data
	_ = first.CloseWithError(0, "")

	second, err := Dial(dialCtx(t), addr, cfg)
	if err != nil {
		t.Fatalf("resumed dial: %v", err)
	}
	defer second.CloseWithError(0, "")
	<-second.HandshakeComplete()
	if !second.ConnectionState().TLS.DidResume {
		t.Fatal("second connection did not resume the session")
	}
	if second.ConnectionState().Used0RTT {
		t.Fatal("Dial sent 0-RTT with Disable0RTT set")
	}
}
