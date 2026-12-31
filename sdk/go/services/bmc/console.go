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

package bmc

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const (
	// consoleWriteSize is the most input one message carries.
	consoleWriteSize = 32 * 1024

	// consoleCloseWait is how long Close waits for the daemon to end the
	// session before it drops the stream.
	consoleCloseWait = 30 * time.Second
)

// Console is the open serial console of one system. Read may run beside Write
// and SendBreak, and Close unblocks a Read.
type Console struct {
	profileID uint64
	stream    platformv1.BMCService_AttachConsoleClient
	cancel    context.CancelFunc

	// sendMu serializes the messages to the daemon, and guards closed.
	sendMu sync.Mutex
	closed bool

	// recvMu serializes the messages from the daemon, and guards the fields
	// below.
	recvMu  sync.Mutex
	pending []byte
	ended   error

	close func() error
}

var _ io.ReadWriteCloser = (*Console)(nil)

// AttachConsole opens the serial console of the system identified by the given
// profile ID. A system has one console session at a time, and a second one is
// refused. The console ends when ctx ends. It is served over gRPC, the Unix
// socket and the embedded client.
func (c *Client) AttachConsole(ctx context.Context, profileID uint64) (*Console, error) {
	ctx, cancel := context.WithCancel(ctx)
	stream, err := c.grpc.AttachConsole(ctx)
	if err != nil {
		cancel()
		return nil, &ErrConsoleFailed{ProfileID: profileID, Cause: err}
	}
	// A send on a refused stream is io.EOF, and the receive says why.
	err = stream.Send(&platformv1.BMCConsoleInput{Input: &platformv1.BMCConsoleInput_ProfileId{ProfileId: profileID}})
	if err == nil || errors.Is(err, io.EOF) {
		// The first output is empty, and says that the console is open.
		_, err = stream.Recv()
	}
	if err != nil {
		cancel()
		return nil, &ErrConsoleFailed{ProfileID: profileID, Cause: err}
	}
	console := &Console{profileID: profileID, stream: stream, cancel: cancel}
	console.close = sync.OnceValue(console.closeStream)
	return console, nil
}

// Read reads the output of the system. It returns io.EOF when the session has
// ended without an error.
func (c *Console) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	for len(c.pending) == 0 {
		if c.ended != nil {
			return 0, c.ended
		}
		c.receive()
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// receive takes the daemon's next message, or keeps why the session ended.
// The caller holds recvMu.
func (c *Console) receive() {
	out, err := c.stream.Recv()
	switch {
	case err == nil:
		c.pending = out.GetData()
	case errors.Is(err, io.EOF):
		c.ended = io.EOF
	default:
		c.ended = &ErrConsoleFailed{ProfileID: c.profileID, Cause: err}
	}
}

// Write sends p to the system as console input. A write to a session that has
// ended fails with io.ErrClosedPipe, and Read says why it ended.
func (c *Console) Write(p []byte) (int, error) {
	sent := 0
	for sent < len(p) {
		part := p[sent:min(sent+consoleWriteSize, len(p))]
		if err := c.send(&platformv1.BMCConsoleInput{Input: &platformv1.BMCConsoleInput_Data{Data: part}}); err != nil {
			return sent, err
		}
		sent += len(part)
	}
	return sent, nil
}

// SendBreak sends a serial break to the system.
func (c *Console) SendBreak() error {
	return c.send(&platformv1.BMCConsoleInput{Input: &platformv1.BMCConsoleInput_SerialBreak{SerialBreak: true}})
}

func (c *Console) send(in *platformv1.BMCConsoleInput) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	var err error = io.EOF
	if !c.closed {
		err = c.stream.Send(in)
	}
	if errors.Is(err, io.EOF) {
		err = io.ErrClosedPipe
	}
	if err != nil {
		return &ErrConsoleFailed{ProfileID: c.profileID, Cause: err}
	}
	return nil
}

// Close ends the session and waits for the daemon to end its side, so the
// console is free when it returns. It returns the error the session ended
// with, unless a Read has returned it already. Close may be called more than
// once.
func (c *Console) Close() error { return c.close() }

func (c *Console) closeStream() error {
	defer c.cancel()
	defer time.AfterFunc(consoleCloseWait, c.cancel).Stop()
	c.sendMu.Lock()
	c.closed = true
	err := c.stream.CloseSend()
	c.sendMu.Unlock()
	if err != nil {
		return &ErrConsoleFailed{ProfileID: c.profileID, Cause: err}
	}
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	if c.ended != nil {
		return nil
	}
	for c.ended == nil {
		c.receive()
	}
	// The output that came after the close has no reader.
	c.pending = nil
	if errors.Is(c.ended, io.EOF) {
		return nil
	}
	return c.ended
}
