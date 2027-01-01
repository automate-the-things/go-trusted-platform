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
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startAgentWithConfigForClient runs a Server whose TLS configuration
// carries a GetConfigForClient callback returning cb's config.
func startAgentWithConfigForClient(t *testing.T, ca *testCA, cb func(*tls.ClientHelloInfo) (*tls.Config, error)) string {
	t.Helper()
	srv, err := NewServer(&tls.Config{
		Certificates:       []tls.Certificate{ca.issue(t, testServerName, x509.ExtKeyUsageServerAuth, testServerName)},
		ClientCAs:          ca.pool,
		GetConfigForClient: cb,
	}, []string{testDeployerName}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, pc) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
		_ = pc.Close()
	})
	return pc.LocalAddr().String()
}

// A GetConfigForClient callback returning a default configuration must not
// drop the client certificate requirement.
func TestHardenServerConfigNoSessionTickets(t *testing.T) {
	conf := &tls.Config{}
	hardenServerConfig(conf, x509.NewCertPool())
	if conf.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("ClientAuth = %v, want RequireAndVerifyClientCert", conf.ClientAuth)
	}
	if !conf.SessionTicketsDisabled {
		t.Fatal("a listener that checks client certificates issues session tickets")
	}
}

func TestServerConfigForClientKeepsClientAuth(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	leaf := ca.issue(t, testServerName, x509.ExtKeyUsageServerAuth, testServerName)
	addr := startAgentWithConfigForClient(t, ca, func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{leaf}, NextProtos: []string{ALPN}}, nil
	})

	c, err := NewClient(addr, &tls.Config{
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &tls.Certificate{}, nil
		},
		RootCAs:    ca.pool,
		ServerName: testServerName,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	marker := filepath.Join(t.TempDir(), "ran")
	ctx := testCtx(t)
	err = c.Connect(ctx)
	if err == nil {
		_, err = c.Run(ctx, "touch '"+marker+"'")
	}
	if err == nil {
		t.Fatalf("a client with no certificate was accepted through GetConfigForClient")
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("the agent ran a command for a client with no certificate (stat: %v)", statErr)
	}
}

// A callback returning a nil configuration falls back to the hardened base.
func TestServerConfigForClientNilFallsBack(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	addr := startAgentWithConfigForClient(t, ca, func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return nil, nil
	})
	c := newTestClient(t, addr, ca, ca)
	ctx := testCtx(t)
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	out, err := c.Run(ctx, "printf ok")
	if err != nil || out != "ok" {
		t.Fatalf("Run = (%q, %v), want (\"ok\", nil)", out, err)
	}
}

// TestServeCancelStopsRunningCommand cancels Serve's context while a
// long-running command is in flight: the command's process group is
// killed, so the client's Run and Serve both return promptly instead of
// waiting out the sleep (Codex round 3 finding 3 on #1853).
func TestServeCancelStopsRunningCommand(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	srv, err := NewServer(&tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, testServerName, x509.ExtKeyUsageServerAuth, testServerName)},
		ClientCAs:    ca.pool,
	}, []string{testDeployerName}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	serveCtx, cancelServe := context.WithCancel(context.Background())
	defer cancelServe()
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(serveCtx, pc) }()

	c := newTestClient(t, pc.LocalAddr().String(), ca, ca)
	connectCtx, cancelConnect := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelConnect()
	if err := c.Connect(connectCtx); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	type runResult struct {
		out string
		err error
	}
	runDone := make(chan runResult, 1)
	runCtx, cancelRun := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancelRun()
	started := filepath.Join(t.TempDir(), "started")
	go func() {
		out, err := c.Run(runCtx, "touch '"+started+"'; sleep 300; echo done")
		runDone <- runResult{out: out, err: err}
	}()

	// Cancel once the agent's shell runs the command.
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	startLimit := time.After(30 * time.Second)
	for running := false; !running; {
		select {
		case r := <-runDone:
			t.Fatalf("Run returned before cancel: out=%q err=%v", r.out, r.err)
		case <-startLimit:
			t.Fatal("the agent did not start the command")
		case <-poll.C:
			_, err := os.Stat(started)
			running = err == nil
		}
	}
	cancelServe()

	const limit = 5 * time.Second
	deadline := time.After(limit)
	select {
	case r := <-runDone:
		if r.err == nil {
			t.Fatalf("Run after cancel: err = nil, out = %q; want an error", r.out)
		}
		if strings.Contains(r.out, "done") {
			t.Fatalf("Run output = %q: the command ran to completion", r.out)
		}
	case <-deadline:
		t.Fatalf("Run did not return within %s of cancelling Serve", limit)
	}
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve after cancel: %v", err)
		}
	case <-deadline:
		t.Fatalf("Serve did not return within %s of cancel", limit)
	}
}

// clientWithName returns a Client whose leaf carries name as its only DNS
// SAN, issued by ca, trusting ca for the agent.
func clientWithName(t *testing.T, addr string, ca *testCA, name string) *Client {
	t.Helper()
	c, err := NewClient(addr, &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, name, x509.ExtKeyUsageClientAuth, name)},
		RootCAs:      ca.pool,
		ServerName:   testServerName,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestServerRefusesUnnamedDeployer: a client certificate the agent's CA
// signed, whose DNS SANs carry none of the agent's deployer names, is
// refused before any stream is served.
func TestServerRefusesUnnamedDeployer(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	addr := startAgent(t, ca, ca)
	c := clientWithName(t, addr, ca, "intruder")
	marker := filepath.Join(t.TempDir(), "ran")
	ctx := testCtx(t)
	err := c.Connect(ctx)
	if err == nil {
		_, err = c.Run(ctx, "touch '"+marker+"'")
	}
	if err == nil {
		t.Fatalf("a deployer the agent does not name was served")
	}
	if !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("refusal error = %v, want the agent's deployer-not-allowed reason", err)
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("the agent ran a command for an unnamed deployer (stat: %v)", statErr)
	}
}

// TestServerServesNamedDeployer: a client whose leaf carries one of the
// names as a DNS SAN is served.
func TestServerServesNamedDeployer(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	addr := startAgent(t, ca, ca)
	c := clientWithName(t, addr, ca, testDeployerName)
	ctx := testCtx(t)
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	out, err := c.Run(ctx, "printf served")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out != "served" {
		t.Fatalf("Run output = %q, want %q", out, "served")
	}
}

// TestNewServerRequiresDeployerNames: there is no "any certificate of the
// CA" mode; an empty name list is a configuration error.
func TestNewServerRequiresDeployerNames(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	for _, names := range [][]string{nil, {}, {""}} {
		_, err := NewServer(&tls.Config{
			Certificates: []tls.Certificate{ca.issue(t, testServerName, x509.ExtKeyUsageServerAuth, testServerName)},
			ClientCAs:    ca.pool,
		}, names, nil)
		var cfgErr ErrInvalidTLSConfig
		if !errors.As(err, &cfgErr) {
			t.Fatalf("NewServer(names=%q) error = %v, want ErrInvalidTLSConfig", names, err)
		}
	}
}

// TestCheckDeployerNamesTheRefusal: the check the connection handler runs
// returns ErrDeployerNotAllowed for a leaf without a listed name.
func TestCheckDeployerNamesTheRefusal(t *testing.T) {
	ca := newTestCA(t, "test-ca")
	srv, err := NewServer(&tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, testServerName, x509.ExtKeyUsageServerAuth, testServerName)},
		ClientCAs:    ca.pool,
	}, []string{"a.example", testDeployerName}, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	leaf := func(names ...string) []*x509.Certificate {
		cert := ca.issue(t, "leaf", x509.ExtKeyUsageClientAuth, names...)
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatalf("parse leaf: %v", err)
		}
		return []*x509.Certificate{parsed}
	}
	if err := srv.checkDeployer(leaf("other", testDeployerName)); err != nil {
		t.Fatalf("checkDeployer(named) = %v, want nil", err)
	}
	for _, certs := range [][]*x509.Certificate{nil, leaf(), leaf("intruder")} {
		var notAllowed ErrDeployerNotAllowed
		if err := srv.checkDeployer(certs); !errors.As(err, &notAllowed) {
			t.Fatalf("checkDeployer(unnamed) = %v, want ErrDeployerNotAllowed", err)
		}
	}
}
