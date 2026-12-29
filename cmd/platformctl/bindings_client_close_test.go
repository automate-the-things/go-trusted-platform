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

package main

import (
	"errors"
	"io"
	"log/slog"
	"testing"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
)

// countingClient counts Close calls; the bindings under test call nothing else.
type countingClient struct {
	platform.Client
	closed int
	err    error
}

func (c *countingClient) Close() error {
	c.closed++
	return c.err
}

// A replaced client is closed; setting the same client again closes nothing.
func TestConnectionBinding_SetClientClosesTheReplacedClient(t *testing.T) {
	conn := NewConnectionBinding(slog.New(slog.NewTextHandler(io.Discard, nil)))
	first, second := &countingClient{}, &countingClient{}
	var cl1, cl2 platform.Client = first, second

	conn.SetClient(&cl1)
	conn.SetClient(&cl2)
	conn.SetClient(&cl2)

	if first.closed != 1 {
		t.Errorf("replaced client closed %d times, want 1", first.closed)
	}
	if second.closed != 0 {
		t.Errorf("current client closed %d times, want 0", second.closed)
	}
}

// A failed stop reaches the caller, and the binding is stopped all the same.
func TestEmbeddedServerBinding_StopReportsAFailure(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	errClose := errors.New("close failed")
	var cl platform.Client = &countingClient{err: errClose}
	conn.SetClient(&cl)
	binding := NewEmbeddedServerBinding(logger, conn)
	binding.running.Store(true)

	err := binding.Stop()

	var serverErr *EmbeddedServerError
	if !errors.As(err, &serverErr) || serverErr.Op != "stop" || !errors.Is(err, errClose) {
		t.Fatalf("err = %v, want EmbeddedServerError{Op: stop} with the cause", err)
	}
	if binding.IsRunning() || conn.IsConnected() {
		t.Error("the binding still reports running or connected after Stop")
	}
}
