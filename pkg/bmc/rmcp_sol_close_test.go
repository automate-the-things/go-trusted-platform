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

package bmc

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// heldWriteConn holds the first console packet between its numbering and the
// socket until release is called, or until another packet passes it.
type heldWriteConn struct {
	net.Conn
	held     chan struct{}
	released chan struct{}
	release  func()

	mu      sync.Mutex // guards numbers
	numbers []uint32
}

func newHeldWriteConn(conn net.Conn) *heldWriteConn {
	released := make(chan struct{})
	return &heldWriteConn{
		Conn:     conn,
		held:     make(chan struct{}),
		released: released,
		release:  sync.OnceFunc(func() { close(released) }),
	}
}

func (c *heldWriteConn) Write(packet []byte) (int, error) {
	if packet[5]&0x3F == payloadTypeSOL {
		close(c.held)
		<-c.released
	}
	c.mu.Lock()
	c.numbers = append(c.numbers, binary.LittleEndian.Uint32(packet[10:14]))
	c.mu.Unlock()
	c.release()
	return c.Conn.Write(packet)
}

// onMessage is a slog.Handler that calls run for each record with message.
type onMessage struct {
	slog.Handler
	message string
	run     func()
}

func (onMessage) Enabled(context.Context, slog.Level) bool { return true }

func (h onMessage) Handle(_ context.Context, record slog.Record) error {
	if record.Message == h.message {
		h.run()
	}
	return nil
}

// The BMC drops a packet that arrives after its successor. A close during a
// write numbers Deactivate Payload after the packet of that write has left.
func TestSOLSession_CloseFollowsTheRunningWrite(t *testing.T) {
	s, listener := loopbackSession(t, 5*time.Second)
	conn := newHeldWriteConn(s.conn)
	s.conn = conn
	sol := &SOLSession{
		session: s,
		logger: slog.New(onMessage{
			Handler: slog.DiscardHandler, message: "bmc: SOL close waits for the writer", run: conn.release,
		}),
		output:   make(chan []byte, 1),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
		answers:  make(chan solAnswer, solMaxSequence),
	}
	sol.active.Store(true)
	go sol.receiveLoop()

	// The controller answers Deactivate Payload alone.
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		buf := make([]byte, maxUDPRecvSize)
		for {
			n, from, err := listener.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n > 5 && buf[5]&0x3F == payloadTypeIPMI {
				_, _ = listener.WriteToUDP(solIPMIResponse(cmdDeactivatePayload, 0, nil), from)
			}
		}
	}()
	defer func() {
		_ = listener.Close()
		<-ended
	}()

	wrote := make(chan error, 1)
	go func() {
		_, err := sol.Write([]byte("x"))
		wrote <- err
	}()
	<-conn.held
	if err := sol.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := <-wrote; !errors.As(err, new(ErrSOLSessionClosed)) {
		t.Errorf("Write = %v, want ErrSOLSessionClosed", err)
	}
	if want := []uint32{1, 2}; !slices.Equal(conn.numbers, want) {
		t.Errorf("the packets left with the numbers %v, want %v", conn.numbers, want)
	}
}
