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
	"fmt"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/pollstream"
)

// handlerFunc is the signature for all unary gRPC service method handlers.
type handlerFunc func(ctx context.Context, req interface{}) (interface{}, error)

// embeddedClientConn implements grpc.ClientConnInterface by dispatching
// gRPC method strings to in-process service handlers using O(1) map lookup.
type embeddedClientConn struct {
	handlers map[string]handlerFunc
	streams  map[string]streamHandlerFunc
	caller   func(context.Context) context.Context
	// life ends when the adapter closes, and ends every open stream with it.
	life context.Context
	end  context.CancelFunc

	// mu guards closed, so that no handler starts once close waits for active.
	mu     sync.Mutex
	closed bool
	active sync.WaitGroup
}

// errClosed is what a stream of a closed connection returns.
func errClosed() error {
	return status.Error(codes.Canceled, "embedded: the client connection is closed")
}

// begin counts one stream handler, or reports that the connection is closed.
// The handler's end is active.Done.
func (c *embeddedClientConn) begin() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.active.Add(1)
	return true
}

// close ends every open stream and returns once the handlers have returned.
func (c *embeddedClientConn) close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.end()
	c.active.Wait()
}

// newEmbeddedClientConn creates a new embedded client connection from a
// ServiceRegistry, building the O(1) dispatch map for all registered services.
func newEmbeddedClientConn(registry *ServiceRegistry) *embeddedClientConn {
	life, end := context.WithCancel(context.Background())
	return &embeddedClientConn{
		handlers: buildHandlerMap(registry),
		streams:  buildStreamHandlers(registry),
		caller:   registry.CallerContext,
		life:     life,
		end:      end,
	}
}

// Invoke implements grpc.ClientConnInterface.Invoke by dispatching the gRPC
// method to the corresponding in-process service handler. The response is
// copied into reply via protobuf marshal/unmarshal to maintain the same
// serialization semantics as a real gRPC transport. The registry's
// CallerContext, if set, supplies the caller's identity first.
func (c *embeddedClientConn) Invoke(ctx context.Context, method string, args, reply interface{}, opts ...grpc.CallOption) error {
	if err := refuseChannelBinding(opts); err != nil {
		return err
	}

	handler, ok := c.handlers[method]
	if !ok {
		return status.Errorf(codes.Unimplemented, "embedded: method %s not registered", method)
	}

	if c.caller != nil {
		ctx = c.caller(ctx)
	}

	resp, err := handler(ctx, args)
	if err != nil {
		return err
	}

	if resp == nil {
		return nil
	}

	return copyProtoMessage(resp, reply)
}

// refuseChannelBinding refuses a call that must be bound to the channel of
// its connection: an in-process call has no connection at all.
func refuseChannelBinding(opts []grpc.CallOption) error {
	if _, bound := transport.ChannelBindingFrom(opts); bound {
		return &transport.ErrChannelBindingUnavailable{
			Transport: platform.ProtocolEmbedded.String(),
			Reason:    "an in-process call has no TLS connection to bind to",
		}
	}
	return nil
}

// NewStream implements grpc.ClientConnInterface.NewStream. A stream with
// messages both ways runs its handler in process, as the caller the
// registry's CallerContext names. The streams the pollstream package knows
// are followed by long-polling their unary poll method in process; no
// transport timeout bounds an in-process call, so each poll waits the longest
// the service allows. Any other stream is Unimplemented.
func (c *embeddedClientConn) NewStream(ctx context.Context, _ *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	if handler, ok := c.streams[method]; ok {
		if err := refuseChannelBinding(opts); err != nil {
			return nil, err
		}
		if !c.begin() {
			return nil, errClosed()
		}
		ctx, release := c.bind(ctx)
		serverCtx := ctx
		if c.caller != nil {
			serverCtx = c.caller(ctx)
		}
		return openPipe(ctx, serverCtx, handler, func() { release(); c.active.Done() }), nil
	}
	if c.life.Err() != nil {
		return nil, errClosed()
	}
	ctx, release := c.bind(ctx)
	stream, err := pollstream.NewStream(ctx, pollConn{c}, method, 0, opts...)
	if err != nil {
		release()
		return nil, err
	}
	// The caller's context can end with no further receive.
	context.AfterFunc(ctx, release)
	return &polledStream{ClientStream: stream, life: c.life, release: release}, nil
}

// bind returns a context that ends with ctx and when the connection closes.
// release frees it.
func (c *embeddedClientConn) bind(ctx context.Context) (bound context.Context, release func()) {
	bound, cancel := context.WithCancel(ctx)
	detach := context.AfterFunc(c.life, cancel)
	return bound, func() { detach(); cancel() }
}

// pollConn carries the polls of a stream. Each poll counts as a handler, so
// close waits for it, and none starts after close.
type pollConn struct{ *embeddedClientConn }

func (c pollConn) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	if !c.begin() {
		return errClosed()
	}
	defer c.active.Done()
	return c.embeddedClientConn.Invoke(ctx, method, args, reply, opts...)
}

// polledStream is a stream that long polls, and ends when the connection
// closes, also during a poll.
type polledStream struct {
	grpc.ClientStream
	life    context.Context
	release func()
}

// RecvMsg reads the next message. An error ends the stream.
func (p *polledStream) RecvMsg(m any) error {
	if p.life.Err() != nil {
		p.release()
		return errClosed()
	}
	err := p.ClientStream.RecvMsg(m)
	if err == nil {
		return nil
	}
	p.release()
	if p.life.Err() != nil {
		return errClosed()
	}
	return err
}

// copyProtoMessage copies a protobuf message from src to dst via marshal/unmarshal.
// This ensures the same serialization behavior as a real gRPC transport.
func copyProtoMessage(src, dst interface{}) error {
	srcMsg, ok := src.(proto.Message)
	if !ok {
		return status.Errorf(codes.Internal, "embedded: source is not a proto.Message: %T", src)
	}

	dstMsg, ok := dst.(proto.Message)
	if !ok {
		return status.Errorf(codes.Internal, "embedded: destination is not a proto.Message: %T", dst)
	}

	data, err := proto.Marshal(srcMsg)
	if err != nil {
		return status.Errorf(codes.Internal, "embedded: failed to marshal response: %v", err)
	}

	if err := proto.Unmarshal(data, dstMsg); err != nil {
		return status.Errorf(codes.Internal, "embedded: failed to unmarshal response: %v", err)
	}

	return nil
}

// MethodCount returns the number of registered handler methods.
// This is useful for testing and diagnostics.
func (c *embeddedClientConn) MethodCount() int {
	return len(c.handlers)
}

// HasMethod checks if a specific gRPC method is registered in the dispatch map.
func (c *embeddedClientConn) HasMethod(method string) bool {
	_, ok := c.handlers[method]
	return ok
}

// String returns a human-readable representation.
func (c *embeddedClientConn) String() string {
	return fmt.Sprintf("embeddedClientConn{methods: %d}", len(c.handlers))
}

// Ensure embeddedClientConn implements grpc.ClientConnInterface.
var _ grpc.ClientConnInterface = (*embeddedClientConn)(nil)
