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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProxyCodecErrors_WrapCause(t *testing.T) {
	t.Parallel()

	cause := errors.New("short buffer")

	tests := []struct {
		name    string
		err     error
		wantMsg string
	}{
		{
			name:    "decoding failure",
			err:     ErrProxyDecodingFailed{Cause: cause},
			wantMsg: "proxy request decoding failed: short buffer",
		},
		{
			name:    "encoding failure",
			err:     ErrProxyEncodingFailed{Cause: cause},
			wantMsg: "proxy response encoding failed: short buffer",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.wantMsg, tt.err.Error())
			assert.ErrorIs(t, tt.err, cause)
			assert.Equal(t, cause, errors.Unwrap(tt.err))
		})
	}
}
