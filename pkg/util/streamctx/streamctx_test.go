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

package streamctx

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type contextKey string

// recordingStream is a stream with a context of its own that records what is
// sent on it.
type recordingStream struct {
	grpc.ServerStream
	ctx  context.Context
	sent []any
}

func (s *recordingStream) Context() context.Context { return s.ctx }

func (s *recordingStream) SendMsg(m any) error {
	s.sent = append(s.sent, m)
	return nil
}

func TestWithContext(t *testing.T) {
	original := context.WithValue(context.Background(), contextKey("key"), "original")
	replaced := context.WithValue(original, contextKey("key"), "replaced")
	inner := &recordingStream{ctx: original}

	wrapped := WithContext(replaced, inner)

	assert.Equal(t, "replaced", wrapped.Context().Value(contextKey("key")))
	assert.Equal(t, "original", inner.Context().Value(contextKey("key")), "the wrapped stream keeps its context")
	require.NoError(t, wrapped.SendMsg("message"))
	assert.Equal(t, []any{"message"}, inner.sent, "a message goes to the wrapped stream")
}
