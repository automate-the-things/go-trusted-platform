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

package embedded

import (
	"context"
	"io"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// streamHandlerFunc serves the daemon's side of one stream.
type streamHandlerFunc func(stream grpc.ServerStream) error

// buildStreamHandlers returns the streams that run in process with messages
// both ways. A stream that only reads has a poll method instead (pollstream).
func buildStreamHandlers(registry *ServiceRegistry) map[string]streamHandlerFunc {
	handlers := map[string]streamHandlerFunc{}
	if registry.BMC != nil {
		handlers[platformv1.BMCService_AttachConsole_FullMethodName] = func(stream grpc.ServerStream) error {
			return registry.BMC.AttachConsole(&grpc.GenericServerStream[platformv1.BMCConsoleInput, platformv1.BMCConsoleOutput]{ServerStream: stream})
		}
	}
	return handlers
}

// pipe is an in-process stream. A message is handed over only when the other
// side takes it, so neither side runs ahead of the other and nothing is
// pending when the handler returns.
type pipe struct {
	toServer chan []byte
	toClient chan []byte
	// sendClosed is closed when the client has no more to send.
	sendClosed chan struct{}
	closeSend  func()
	// done is closed when the handler has returned, after err is set.
	done chan struct{}
	err  error
}

// openPipe runs handler in process and returns the client's side of its
// stream. ctx ends the stream for both sides, and serverCtx, derived from it,
// is the context the handler sees. release runs once the handler has returned
// and its result can be read.
func openPipe(ctx, serverCtx context.Context, handler streamHandlerFunc, release func()) grpc.ClientStream {
	p := &pipe{
		toServer:   make(chan []byte),
		toClient:   make(chan []byte),
		sendClosed: make(chan struct{}),
		done:       make(chan struct{}),
	}
	p.closeSend = sync.OnceFunc(func() { close(p.sendClosed) })
	serverCtx, cancel := context.WithCancel(serverCtx)
	go func() {
		defer release()
		// The end of the handler ends its context, as over a connection.
		defer cancel()
		p.err = handler(&serverPipe{pipe: p, ctx: serverCtx})
		close(p.done)
	}()
	return &clientPipe{pipe: p, ctx: ctx}
}

// clientPipe is the caller's side of a pipe.
type clientPipe struct {
	*pipe
	ctx context.Context
}

// Header returns no metadata: an in-process call has none.
func (c *clientPipe) Header() (metadata.MD, error) { return nil, nil }

// Trailer returns no metadata: an in-process call has none.
func (c *clientPipe) Trailer() metadata.MD { return nil }

// CloseSend tells the handler that no more messages follow.
func (c *clientPipe) CloseSend() error {
	c.closeSend()
	return nil
}

// Context returns the caller's context.
func (c *clientPipe) Context() context.Context { return c.ctx }

// SendMsg hands m to the handler. It returns io.EOF when the stream has
// ended; RecvMsg then says why.
func (c *clientPipe) SendMsg(m any) error {
	data, err := marshalMessage(m)
	if err != nil {
		return err
	}
	select {
	case <-c.sendClosed:
		return status.Error(codes.Internal, "embedded: SendMsg called after CloseSend")
	default:
	}
	select {
	case c.toServer <- data:
		return nil
	case <-c.done:
		return io.EOF
	case <-c.ctx.Done():
		return io.EOF
	}
}

// RecvMsg reads the handler's next message into m. It returns io.EOF when the
// handler has returned without an error, and the handler's error otherwise.
func (c *clientPipe) RecvMsg(m any) error {
	select {
	case data := <-c.toClient:
		return unmarshalMessage(data, m)
	case <-c.done:
		return c.result()
	case <-c.ctx.Done():
		// The end of the handler ends the context too, and its result says more.
		select {
		case <-c.done:
			return c.result()
		default:
		}
		return status.FromContextError(c.ctx.Err()).Err()
	}
}

// result is what the caller reads once the handler has returned.
func (c *clientPipe) result() error {
	if c.err != nil {
		return c.err
	}
	return io.EOF
}

// serverPipe is the handler's side of a pipe.
type serverPipe struct {
	*pipe
	ctx context.Context
}

// SetHeader drops the metadata: an in-process call has none.
func (s *serverPipe) SetHeader(metadata.MD) error { return nil }

// SendHeader drops the metadata: an in-process call has none.
func (s *serverPipe) SendHeader(metadata.MD) error { return nil }

// SetTrailer drops the metadata: an in-process call has none.
func (s *serverPipe) SetTrailer(metadata.MD) {}

// Context returns the context of the call, which names its caller.
func (s *serverPipe) Context() context.Context { return s.ctx }

// SendMsg hands m to the caller.
func (s *serverPipe) SendMsg(m any) error {
	data, err := marshalMessage(m)
	if err != nil {
		return err
	}
	select {
	case s.toClient <- data:
		return nil
	case <-s.ctx.Done():
		return status.FromContextError(s.ctx.Err()).Err()
	}
}

// RecvMsg reads the caller's next message into m. It returns io.EOF once the
// caller has closed its side.
func (s *serverPipe) RecvMsg(m any) error {
	select {
	case data := <-s.toServer:
		return unmarshalMessage(data, m)
	case <-s.sendClosed:
		return io.EOF
	case <-s.ctx.Done():
		return status.FromContextError(s.ctx.Err()).Err()
	}
}

// marshalMessage copies m, so that its sender may use it again at once.
func marshalMessage(m any) ([]byte, error) {
	msg, ok := m.(proto.Message)
	if !ok {
		return nil, status.Errorf(codes.Internal, "embedded: source is not a proto.Message: %T", m)
	}
	data, err := proto.Marshal(msg)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "embedded: failed to marshal message: %v", err)
	}
	return data, nil
}

func unmarshalMessage(data []byte, m any) error {
	msg, ok := m.(proto.Message)
	if !ok {
		return status.Errorf(codes.Internal, "embedded: destination is not a proto.Message: %T", m)
	}
	if err := proto.Unmarshal(data, msg); err != nil {
		return status.Errorf(codes.Internal, "embedded: failed to unmarshal message: %v", err)
	}
	return nil
}

var (
	_ grpc.ClientStream = (*clientPipe)(nil)
	_ grpc.ServerStream = (*serverPipe)(nil)
)
