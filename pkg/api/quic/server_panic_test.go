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

//go:build codec_msgpack

package quic

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	quicgo "github.com/quic-go/quic-go"
)

type panickingHandler struct{}

func (panickingHandler) HandleRequest(context.Context, *quicwire.Request) *quicwire.Response {
	panic("handler detail")
}

// A panicking handler answers the client with an internal error, without the
// panic's text, before the stream closes.
func TestServer_HandlerPanicAnswersInternalError(t *testing.T) {
	serverTLS, err := GenerateSelfSignedTLSConfig()
	if err != nil {
		t.Fatalf("build the server TLS configuration: %v", err)
	}
	server, err := NewServer(&ServerConfig{ListenAddr: "127.0.0.1:0", TLSConfig: serverTLS}, WithHandler(panickingHandler{}))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = server.Stop() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	clientTLS := generateTestClientTLSConfig(serverTLS)
	clientTLS.NextProtos = []string{quicwire.ALPNProtocol}
	conn, err := quicgo.DialAddr(ctx, server.ListenAddr(), clientTLS, &quicgo.Config{})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.CloseWithError(0, "") }()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open a stream: %v", err)
	}
	if err := quicwire.WriteRequest(stream, &quicwire.Request{Opcode: quicwire.OpCAList}); err != nil {
		t.Fatalf("write the request: %v", err)
	}

	resp, err := quicwire.ReadResponse(stream)
	if err != nil {
		t.Fatalf("read the response: %v", err)
	}
	if resp.Status != quicwire.StatusInternalError {
		t.Fatalf("status = %s, want an internal error", quicwire.StatusToString(resp.Status))
	}
	if strings.Contains(string(resp.Payload), "handler detail") {
		t.Fatalf("the response carries the panic text: %q", resp.Payload)
	}
}
