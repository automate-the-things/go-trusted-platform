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

//go:build integration

package iam

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	quicgo "github.com/quic-go/quic-go"
)

// stoppedStream closes its write side only after the server's stop of reading
// has reached the client, the order in which Close returns an error.
type stoppedStream struct {
	*quicgo.Stream
	t        *testing.T
	closeErr error
}

func (s *stoppedStream) Close() error {
	select {
	case <-s.Stream.Context().Done():
	case <-time.After(10 * time.Second):
		s.t.Error("the server's stop of reading did not reach the client")
	}
	err := s.Stream.Close()
	if s.closeErr == nil {
		s.closeErr = err
	}
	return err
}

// openStoppedStream returns a client stream to a QUIC server that reads one
// request frame, writes answer (nothing when nil) and stops reading, as
// handleStream in pkg/api/quic/server.go does.
func openStoppedStream(t *testing.T, answer *quicwire.Response) *stoppedStream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	// httptest supplies a certificate for example.com and the pool that trusts it.
	certSource := httptest.NewTLSServer(nil)
	defer certSource.Close()
	roots := x509.NewCertPool()
	roots.AddCert(certSource.Certificate())

	listener, err := quicgo.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: certSource.TLS.Certificates,
		NextProtos:   []string{quicwire.ALPNProtocol},
		MinVersion:   tls.VersionTLS13,
	}, nil)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	served := make(chan struct{})
	t.Cleanup(func() {
		_ = listener.Close()
		<-served
	})
	go func() {
		defer close(served)
		conn, err := listener.Accept(ctx)
		if err != nil {
			t.Errorf("accept connection: %v", err)
			return
		}
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			t.Errorf("accept stream: %v", err)
			return
		}
		if _, err := quicwire.ReadRequest(stream); err != nil {
			t.Errorf("read request: %v", err)
		}
		if answer != nil {
			if err := quicwire.WriteResponse(stream, answer); err != nil {
				t.Errorf("write response: %v", err)
			}
		}
		stream.CancelRead(0)
		if err := stream.Close(); err != nil {
			t.Errorf("close server stream: %v", err)
		}
	}()

	conn, err := quicgo.DialAddr(ctx, listener.Addr().String(), &tls.Config{
		RootCAs:    roots,
		ServerName: "example.com",
		NextProtos: []string{quicwire.ALPNProtocol},
		MinVersion: tls.VersionTLS13,
	}, nil)
	if err != nil {
		cancel()
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "done") })
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if err := stream.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	return &stoppedStream{Stream: stream, t: t}
}

// TestQUICAdapterAnswerBeforeClose: a request the server answered succeeds
// although the server stopped reading before the client closed its write side.
func TestQUICAdapterAnswerBeforeClose(t *testing.T) {
	stream := openStoppedStream(t, &quicwire.Response{Status: quicwire.StatusOK, Payload: []byte("served")})

	payload, err := (&QUICAdapter{}).exchange(stream, quicwire.OpIAMUserCreate, []byte("{}"))
	if stream.closeErr == nil {
		t.Fatal("Close returned no error: the test did not reach the case it is for")
	}
	if err != nil {
		t.Fatalf("answered request failed: %v", err)
	}
	if string(payload) != "served" {
		t.Fatalf("payload = %q, want %q", payload, "served")
	}
}

// TestQUICAdapterNoAnswer: a stream that ends without an answer is a failed
// request whose error names both the Close error and the read error.
func TestQUICAdapterNoAnswer(t *testing.T) {
	stream := openStoppedStream(t, nil)

	_, err := (&QUICAdapter{}).exchange(stream, quicwire.OpIAMUserCreate, []byte("{}"))
	if err == nil {
		t.Fatal("a request without an answer succeeded")
	}
	if stream.closeErr == nil {
		t.Fatal("Close returned no error: the test did not reach the case it is for")
	}
	for _, want := range []string{"failed to read response: ", "EOF", "failed to close write: " + stream.closeErr.Error()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}
