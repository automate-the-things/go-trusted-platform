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

package tpmnv

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCheckIndex_AcceptsNVRange(t *testing.T) {
	// The TCG EK certificate index sits inside the range; both ends are
	// inclusive.
	for _, index := range []uint32{IndexFirst, 0x01C00002, IndexLast} {
		assert.NoError(t, CheckIndex(index), "0x%08x", index)
	}
}

func TestCheckIndex_RejectsOtherHandleTypes(t *testing.T) {
	// 0 is the missing index; 0x00000017 a PCR; 0x81000001 a persistent
	// key; 0x02000000 a session. None of them is an NV index.
	for _, index := range []uint32{0, 0x00000017, IndexFirst - 1, IndexLast + 1, 0x81000001} {
		err := CheckIndex(index)
		var typed ErrIndexOutOfRange
		require.ErrorAs(t, err, &typed, "0x%08x", index)
		assert.Equal(t, index, typed.Index)
	}
}

func TestCheckSpan_AcceptsUpToMaxSpan(t *testing.T) {
	assert.NoError(t, CheckSpan(0, 0))
	assert.NoError(t, CheckSpan(0, MaxSpan))
	assert.NoError(t, CheckSpan(MaxSpan, 0))
	assert.NoError(t, CheckSpan(100, MaxSpan-100))
}

func TestCheckSpan_RejectsWrap(t *testing.T) {
	// Each of these would wrap the UINT16 offset NVRead/NVWrite carry.
	cases := []struct {
		offset uint32
		size   uint64
	}{
		{0, MaxSpan + 1},
		{MaxSpan, 1},
		{100, MaxSpan - 99},
		{^uint32(0), ^uint64(0) >> 1},
	}
	for _, tc := range cases {
		err := CheckSpan(tc.offset, tc.size)
		var typed ErrSpanTooLarge
		require.ErrorAs(t, err, &typed, "offset %d size %d", tc.offset, tc.size)
		assert.Equal(t, tc.offset, typed.Offset)
		assert.Equal(t, tc.size, typed.Size)
	}
}

// cov964AssertInvalidArgument checks that err converts to a gRPC
// InvalidArgument status carrying want as its message.
func cov964AssertInvalidArgument(t *testing.T, err error, want string) {
	t.Helper()
	if err.Error() != want {
		t.Fatalf("Error() = %q, want %q", err.Error(), want)
	}
	st, ok := status.FromError(err)
	if !ok {
		t.Fatalf("%T does not carry a gRPC status", err)
	}
	if st.Code() != codes.InvalidArgument {
		t.Fatalf("status code = %v, want %v", st.Code(), codes.InvalidArgument)
	}
	if st.Message() != want {
		t.Fatalf("status message = %q, want %q", st.Message(), want)
	}
}

func TestCov964CheckIndexOutsideRangeIsInvalidArgument(t *testing.T) {
	tests := []struct {
		name  string
		index uint32
		want  string
	}{
		{
			name:  "one below the first NV index",
			index: IndexFirst - 1,
			want:  "NV index 0x00ffffff is outside the NV index range 0x01000000-0x01ffffff",
		},
		{
			name:  "one past the last NV index",
			index: IndexLast + 1,
			want:  "NV index 0x02000000 is outside the NV index range 0x01000000-0x01ffffff",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckIndex(tt.index)
			var rangeErr ErrIndexOutOfRange
			if !errors.As(err, &rangeErr) {
				t.Fatalf("CheckIndex(0x%08x) = %v, want ErrIndexOutOfRange", tt.index, err)
			}
			if rangeErr.Index != tt.index {
				t.Fatalf("Index = 0x%08x, want 0x%08x", rangeErr.Index, tt.index)
			}
			cov964AssertInvalidArgument(t, err, tt.want)
		})
	}
}

func TestCov964CheckSpanPastMaxIsInvalidArgument(t *testing.T) {
	tests := []struct {
		name   string
		offset uint32
		size   uint64
		want   string
	}{
		{
			name:   "one byte at the end of the address space",
			offset: MaxSpan,
			size:   1,
			want:   "NV access of 1 bytes at offset 65535 exceeds the 65535-byte NV address space",
		},
		{
			name:   "one byte more than the address space from offset zero",
			offset: 0,
			size:   MaxSpan + 1,
			want:   "NV access of 65536 bytes at offset 0 exceeds the 65535-byte NV address space",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckSpan(tt.offset, tt.size)
			var spanErr ErrSpanTooLarge
			if !errors.As(err, &spanErr) {
				t.Fatalf("CheckSpan(%d, %d) = %v, want ErrSpanTooLarge", tt.offset, tt.size, err)
			}
			if spanErr.Offset != tt.offset || spanErr.Size != tt.size {
				t.Fatalf("ErrSpanTooLarge = %+v, want offset %d size %d", spanErr, tt.offset, tt.size)
			}
			cov964AssertInvalidArgument(t, err, tt.want)
		})
	}
}
