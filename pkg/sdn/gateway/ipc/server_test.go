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

//go:build linux

package ipc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
)

func TestCov964_ApplyDesiredRefusesAMalformedDocument(t *testing.T) {
	node := &fakeNode{state: gateway.GatewayStateRunning}
	srv := NewServer(node, selfPolicy())

	_, err := srv.ApplyDesired(context.Background(), &ipcv1.ApplyDesiredRequest{DesiredJson: []byte("{")})
	var document *ErrDocument
	if !errors.As(err, &document) || document.Document != "desired config" {
		t.Fatalf("ApplyDesired err = %v, want *ErrDocument for the desired config", err)
	}
	if node.applied != nil {
		t.Fatal("a malformed desired config reached the node")
	}
}

func TestCov964_AddrNamesTheListeningSocket(t *testing.T) {
	if addr := NewServer(&fakeNode{}, selfPolicy()).Addr(); addr != "" {
		t.Fatalf("Addr before Listen = %q, want empty", addr)
	}

	srv, _ := serve(t, &fakeNode{state: gateway.GatewayStateRunning}, selfPolicy())
	if addr := srv.Addr(); filepath.Base(addr) != "p.sock" {
		t.Fatalf("Addr = %q, want the listening socket path", addr)
	}
}

func TestCov964_ServeReturnsTheListenerFailure(t *testing.T) {
	dir, err := os.MkdirTemp("", "gwipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	srv := NewServer(&fakeNode{}, selfPolicy())
	if err := srv.Listen(filepath.Join(dir, "p.sock"), 0o600, -1); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(srv.Stop)
	if err := srv.listener.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	err = srv.Serve()
	var notListening *ErrServerNotListening
	if err == nil || errors.As(err, &notListening) {
		t.Fatalf("Serve err = %v, want the closed listener's accept error", err)
	}
}
