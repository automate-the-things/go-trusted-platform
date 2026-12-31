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

// Package streamctx gives a gRPC server stream another context, which is how
// a stream interceptor hands the identity it verified to the handler. It is a
// leaf package that builds on every platform: the Linux-only peer-credential
// interceptors (pkg/util/peercred) and the OIDC interceptor (pkg/api/grpc)
// both use it.
package streamctx

import (
	"context"

	"google.golang.org/grpc"
)

// serverStream is a grpc.ServerStream with a context of its own.
type serverStream struct {
	grpc.ServerStream
	ctx context.Context
}

// Context returns the context given to WithContext.
func (s *serverStream) Context() context.Context {
	return s.ctx
}

// WithContext returns stream with ctx as its context; everything else goes to
// stream.
func WithContext(ctx context.Context, stream grpc.ServerStream) grpc.ServerStream {
	return &serverStream{ServerStream: stream, ctx: ctx}
}
