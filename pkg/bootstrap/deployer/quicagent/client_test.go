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

package quicagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewClientRejectsInsecureSkipVerify(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	cfg := &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, "deployer", x509.ExtKeyUsageClientAuth)},
		RootCAs:      ca.pool,
		ServerName:   testServerName,
	}
	// The test asserts NewClient refuses a config that skips verification.
	cfg.InsecureSkipVerify = true
	_, err := NewClient(idleAddr(), cfg)
	var cfgErr ErrInvalidTLSConfig
	if !errors.As(err, &cfgErr) {
		t.Fatalf("NewClient with InsecureSkipVerify error = %v, want ErrInvalidTLSConfig", err)
	}
}

func TestConnectRejectsUntrustedServer(t *testing.T) {
	agentCA := newTestCA(t, "agent-ca")
	otherCA := newTestCA(t, "other-ca")
	addr := startAgent(t, agentCA, agentCA)
	c := newTestClient(t, addr, otherCA, agentCA)
	if err := c.Connect(testCtx(t)); err == nil {
		t.Fatalf("Connect accepted an agent certificate from an untrusted CA")
	}
}

// TestApprovedCipherSuite holds the suite check both ends run after the
// handshake: the two AES-GCM TLS 1.3 suites pass, ChaCha20-Poly1305 is
// refused with ErrCipherSuite naming it.
func TestApprovedCipherSuite(t *testing.T) {
	cases := []struct {
		suite uint16
		ok    bool
	}{
		{tls.TLS_AES_128_GCM_SHA256, true},
		{tls.TLS_AES_256_GCM_SHA384, true},
		{tls.TLS_CHACHA20_POLY1305_SHA256, false},
	}
	for _, tc := range cases {
		t.Run(tls.CipherSuiteName(tc.suite), func(t *testing.T) {
			err := approvedCipherSuite(tc.suite)
			if tc.ok {
				if err != nil {
					t.Fatalf("approvedCipherSuite(%s) = %v, want nil", tls.CipherSuiteName(tc.suite), err)
				}
				return
			}
			var suiteErr ErrCipherSuite
			if !errors.As(err, &suiteErr) {
				t.Fatalf("approvedCipherSuite(%s) = %v, want ErrCipherSuite", tls.CipherSuiteName(tc.suite), err)
			}
			if suiteErr.Suite != tc.suite {
				t.Fatalf("ErrCipherSuite.Suite = %#04x, want %#04x", suiteErr.Suite, tc.suite)
			}
			if !strings.Contains(err.Error(), tls.CipherSuiteName(tc.suite)) {
				t.Fatalf("error %q does not name the suite %s", err, tls.CipherSuiteName(tc.suite))
			}
		})
	}
}

// TestConnectNegotiatesAESGCM shows that a Go client and agent agree on
// TLS 1.3 with an AES-GCM suite over a NIST curve, so the suite check does
// not refuse two ends of this package.
func TestConnectNegotiatesAESGCM(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	addr := startAgent(t, ca, ca)
	c := clientWithName(t, addr, ca, testDeployerName)
	ctx := testCtx(t)
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if _, err := c.Run(ctx, "true"); err != nil {
		t.Fatalf("Run after Connect: %v", err)
	}
	c.mu.Lock()
	state := c.conn.ConnectionState().TLS
	c.mu.Unlock()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("Version = %#04x, want TLS 1.3", state.Version)
	}
	switch state.CipherSuite {
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384:
	default:
		t.Fatalf("CipherSuite = %s, want an AES-GCM suite", tls.CipherSuiteName(state.CipherSuite))
	}
	switch state.CurveID {
	case tls.CurveP256, tls.CurveP384:
	default:
		t.Fatalf("CurveID = %s, want P-256 or P-384", state.CurveID)
	}
}

// promptCtx bounds a call that must fail on its own, before the deadline. The
// deadline only tells such a call from one that waits for its context, so it
// is far above the time the call needs: encoding a frame over the size limit
// takes seconds under the race detector on a busy machine.
func promptCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func TestRunOversizedCommandFailsPromptly(t *testing.T) {
	c := connectedPair(t)
	ctx := promptCtx(t)
	_, err := c.Run(ctx, strings.Repeat("x", maxFrameSize+1))
	var tooLarge ErrFrameTooLarge
	if !errors.As(err, &tooLarge) {
		t.Fatalf("Run error = %v, want ErrFrameTooLarge", err)
	}
	if ctx.Err() != nil {
		t.Fatalf("Run waited for the deadline: %v", ctx.Err())
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func TestRoundTripBodyFailureReturnsPromptly(t *testing.T) {
	// Before connectedPair, so the cleanup stops the agent first: roundTrip
	// does not wait for the agent, which may still hold its temporary file.
	dst := filepath.Join(t.TempDir(), "dst")
	c := connectedPair(t)
	ctx := promptCtx(t)
	boom := errors.New("body source failed")
	body := func(w io.Writer) error {
		_, err := io.Copy(w, failingReader{err: boom})
		return err
	}
	_, err := c.roundTrip(ctx, request{Op: opCopy, Path: dst, Size: 1 << 20}, body)
	if !errors.Is(err, boom) {
		t.Fatalf("roundTrip error = %v, want the body error", err)
	}
	if ctx.Err() != nil {
		t.Fatalf("roundTrip waited for the deadline: %v", ctx.Err())
	}
}
